import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import check_mail_auth as c  # noqa: E402

DOMAIN = "example.com"

GOOD = {
    ("example.com", "MX"): ["10 alt.mx.example.net.", "1 mx.example.net."],
    ("example.com", "TXT"): ["google-site-verification=abc", "v=spf1 include:_spf.example.net ~all"],
    ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:r@example.com"],
    ("_spf.example.net", "TXT"): ["v=spf1 ip4:192.0.2.0/24 ~all"],
    ("google._domainkey.example.com", "TXT"): ["v=DKIM1; k=rsa; p=MIIB"],
}


def resolver(zone, fail=()):
    def resolve(name, rtype):
        if (name, rtype) in fail:
            raise c.QueryError(f"{rtype} {name}: SERVFAIL")
        return list(zone.get((name, rtype), []))

    return resolve


class ParseDig(unittest.TestCase):
    def test_servfail_is_reported_not_treated_as_empty(self):
        out = ";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 1\n"
        self.assertEqual(c.parse_dig(out, "TXT"), ("SERVFAIL", []))

    def test_missing_header_is_an_error(self):
        with self.assertRaises(c.QueryError):
            c.parse_dig("", "TXT")

    def test_keeps_only_requested_type_after_cname(self):
        out = (
            ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 2\n"
            ";; ANSWER SECTION:\n"
            "selector1._domainkey.example.com. 300 IN CNAME selector1.example.net.\n"
            'selector1.example.net. 300 IN TXT "v=DKIM1; p=abc"\n'
        )
        self.assertEqual(c.parse_dig(out, "TXT"), ("NOERROR", ['"v=DKIM1; p=abc"']))

    def test_split_txt_strings_join_without_separator(self):
        self.assertEqual(c.join_txt('"v=spf1 include:a" ".example ~all"'), "v=spf1 include:a.example ~all")

    def test_txt_escapes(self):
        self.assertEqual(c.join_txt(r'"a\"b\\c\059d"'), 'a"b\\c;d')


class Spf(unittest.TestCase):
    def spf(self, *records):
        return c.evaluate_spf(list(records))

    def test_softfail_and_fail_pass(self):
        self.assertEqual(self.spf("v=spf1 mx ~all"), c.Row(c.PASS, "~all"))
        self.assertEqual(self.spf("v=spf1 mx -all"), c.Row(c.PASS, "-all"))

    def test_permissive_all_fails(self):
        self.assertEqual(self.spf("v=spf1 +all"), c.Row(c.FAIL, "+all"))
        self.assertEqual(self.spf("v=spf1 ?all"), c.Row(c.FAIL, "?all"))
        self.assertEqual(self.spf("v=spf1 a all"), c.Row(c.FAIL, "all"))

    def test_all_inside_a_hostname_is_not_the_all_mechanism(self):
        self.assertEqual(self.spf("v=spf1 include:smallbiz.example"), c.Row(c.WARN, "missing all"))
        self.assertEqual(self.spf("v=spf1 include:smallbiz.example -all"), c.Row(c.PASS, "-all"))

    def test_multiple_records_fail(self):
        self.assertEqual(self.spf("v=spf1 -all", "v=spf1 ~all"), c.Row(c.FAIL, "multiple records"))

    def test_redirect_and_missing(self):
        self.assertEqual(self.spf("v=spf1 redirect=_spf.example.net"), c.Row(c.PASS, "redirect"))
        self.assertEqual(self.spf("other=1"), c.Row(c.FAIL, "Not configured"))
        self.assertEqual(self.spf("v=spf10 -all"), c.Row(c.FAIL, "Not configured"))


class SpfLookups(unittest.TestCase):
    def count(self, record, zone=None, fail=()):
        txt = {(name, "TXT"): [rec] for name, rec in (zone or {}).items()}
        return c.count_spf_lookups(record, resolver(txt, fail), frozenset({"example.com"}))

    def test_ip_and_all_cost_nothing(self):
        self.assertEqual(self.count("v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 -all"), 0)

    def test_each_lookup_mechanism_costs_one(self):
        self.assertEqual(self.count("v=spf1 a mx/24 a:mail.example.com ptr exists:%{i}.example.com ~all"), 5)

    def test_includes_are_followed(self):
        zone = {
            "_spf.example.net": "v=spf1 include:a.example.net include:b.example.net ~all",
            "a.example.net": "v=spf1 ip4:192.0.2.1 ~all",
            "b.example.net": "v=spf1 mx a ~all",
        }
        # include _spf (1) + include a (1) + include b (1) + mx (1) + a (1)
        self.assertEqual(self.count("v=spf1 include:_spf.example.net -all", zone), 5)

    def test_redirect_counts_unless_all_is_present(self):
        zone = {"_spf.example.net": "v=spf1 mx -all"}
        self.assertEqual(self.count("v=spf1 redirect=_spf.example.net", zone), 2)
        self.assertEqual(self.count("v=spf1 -all redirect=_spf.example.net", zone), 0)

    def test_include_loop_and_broken_include(self):
        with self.assertRaisesRegex(c.SpfError, "include loop"):
            self.count("v=spf1 include:a.example.net -all", {"a.example.net": "v=spf1 include:a.example.net -all"})
        with self.assertRaisesRegex(c.SpfError, "broken include: gone.example.net"):
            self.count("v=spf1 include:gone.example.net -all")

    def test_resolver_failure_propagates(self):
        with self.assertRaises(c.QueryError):
            self.count("v=spf1 include:a.example.net -all", fail={("a.example.net", "TXT")})


class Dmarc(unittest.TestCase):
    def dmarc(self, *records):
        row, policy, _ = c.evaluate_dmarc(list(records))
        return row, policy

    def test_policies(self):
        self.assertEqual(self.dmarc("v=DMARC1; p=reject"), (c.Row(c.PASS, "p=reject"), "reject"))
        self.assertEqual(self.dmarc("v=DMARC1; p=quarantine"), (c.Row(c.WARN, "p=quarantine"), "quarantine"))
        self.assertEqual(self.dmarc("v=DMARC1;  p=none"), (c.Row(c.WARN, "p=none"), "none"))

    def test_subdomain_policy_is_not_the_policy(self):
        self.assertEqual(self.dmarc("v=DMARC1; sp=reject; p=none"), (c.Row(c.WARN, "p=none"), "none"))
        self.assertEqual(self.dmarc("v=DMARC1; sp=reject"), (c.Row(c.FAIL, "p=unknown"), "unknown"))

    def test_partial_pct_is_not_full_reject(self):
        self.assertEqual(self.dmarc("v=DMARC1; p=reject; pct=50"), (c.Row(c.WARN, "p=reject; pct=50"), "reject"))

    def test_multiple_and_missing(self):
        self.assertEqual(self.dmarc("v=DMARC1; p=reject", "v=DMARC1; p=none"), (c.Row(c.FAIL, "multiple records"), "invalid"))
        self.assertEqual(self.dmarc(), (c.Row(c.FAIL, "Not configured"), "missing"))

    def test_weaker_subdomain_policy_is_not_full_reject(self):
        self.assertEqual(self.dmarc("v=DMARC1; p=reject; sp=none"), (c.Row(c.WARN, "p=reject; sp=none"), "reject"))
        self.assertEqual(self.dmarc("v=DMARC1; p=reject; sp=quarantine; pct=50"),
                         (c.Row(c.WARN, "p=reject; pct=50; sp=quarantine"), "reject"))
        self.assertEqual(self.dmarc("v=DMARC1; p=reject; sp=reject"), (c.Row(c.PASS, "p=reject"), "reject"))
        self.assertEqual(self.dmarc("v=DMARC1; p=reject; sp=bogus"), (c.Row(c.PASS, "p=reject"), "reject"))

    def test_weaker_nonexistent_subdomain_policy_is_not_full_reject(self):
        self.assertEqual(self.dmarc("v=DMARC1; p=reject; np=none"), (c.Row(c.WARN, "p=reject; np=none"), "reject"))
        self.assertEqual(self.dmarc("v=DMARC1; p=reject; sp=none; np=quarantine"),
                         (c.Row(c.WARN, "p=reject; sp=none; np=quarantine"), "reject"))
        self.assertEqual(self.dmarc("v=DMARC1; p=reject; sp=none; np=reject"), (c.Row(c.WARN, "p=reject; sp=none"), "reject"))
        self.assertEqual(self.dmarc("v=DMARC1; p=reject; np=reject"), (c.Row(c.PASS, "p=reject"), "reject"))


class Mx(unittest.TestCase):
    def test_lowest_preference_wins(self):
        self.assertEqual(c.evaluate_mx(["10 b.example.", "1 a.example."]), c.Row(c.PASS, "a.example."))

    def test_null_mx_fails(self):
        self.assertEqual(c.evaluate_mx(["0 ."]), c.Row(c.FAIL, "null MX"))


class Check(unittest.TestCase):
    def test_good_domain_scores_three(self):
        result = c.check(DOMAIN, ["default", "google"], resolver(GOOD))
        self.assertEqual(result.score, 3)
        self.assertEqual(result.rows["DKIM"], c.Row(c.PASS, "google"))
        self.assertEqual(result.query_errors, [])

    def test_too_many_spf_lookups_fails(self):
        zone = dict(GOOD)
        zone[("example.com", "TXT")] = ["v=spf1 " + " ".join(f"a:h{i}.example.com" for i in range(11)) + " -all"]
        result = c.check(DOMAIN, ["google"], resolver(zone))
        self.assertEqual(result.rows["SPF"], c.Row(c.FAIL, "11 lookups (max 10)"))
        self.assertEqual(result.score, 2)

    def test_spf_include_lookup_failure_is_a_query_error(self):
        fail = {("_spf.example.net", "TXT")}
        result = c.check(DOMAIN, ["google"], resolver(GOOD, fail))
        self.assertEqual(result.rows["SPF"], c.Row(c.PASS, "~all"))
        self.assertEqual(len(result.query_errors), 1)

    def test_dkim_lookup_failure_is_a_query_error(self):
        fail = {("default._domainkey.example.com", "TXT")}
        result = c.check(DOMAIN, ["default"], resolver(GOOD, fail))
        self.assertEqual(len(result.query_errors), 1)


class Main(unittest.TestCase):
    def run_main(self, zone, fail=(), published=None):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            if published is not None:
                (out / "status.json").write_text(published)
            gh_output = out / "gh_output"
            old = os.environ.get("GITHUB_OUTPUT")
            os.environ["GITHUB_OUTPUT"] = str(gh_output)
            try:
                code = c.main(["--domain", DOMAIN, "--selectors", "google", "--out-dir", d], resolver(zone, fail))
            finally:
                if old is None:
                    del os.environ["GITHUB_OUTPUT"]
                else:
                    os.environ["GITHUB_OUTPUT"] = old
            outputs = dict(line.split("=", 1) for line in gh_output.read_text().splitlines())
            badge = (out / "status.json").read_text() if (out / "status.json").exists() else None
            table = (out / "dns-status.md").read_text()
            return code, outputs, badge, table

    def test_badge_format_is_unchanged(self):
        _, outputs, badge, table = self.run_main(GOOD)
        self.assertEqual(
            badge,
            '{"schemaVersion": 1, "label": "mail alignment", "message": "3/3 · p=reject", "color": "brightgreen"}\n',
        )
        self.assertIn("| MX | ✅ | `mx.example.net.` |\n", table)
        self.assertEqual(outputs["regressed"], "false")

    def test_score_drop_is_a_regression(self):
        published = json.dumps({"schemaVersion": 1, "message": "3/3 · p=reject"})
        zone = dict(GOOD)
        zone[("_dmarc.example.com", "TXT")] = ["v=DMARC1; p=none"]
        _, outputs, _, _ = self.run_main(zone, published=published)
        self.assertEqual(outputs["score"], "2")
        self.assertEqual(outputs["regressed"], "true")

    def test_query_error_leaves_badge_alone_and_is_not_a_regression(self):
        published = '{"message": "3/3 · p=reject"}'
        _, outputs, badge, _ = self.run_main(GOOD, fail={("_dmarc.example.com", "TXT")}, published=published)
        self.assertEqual(outputs["query_error"], "true")
        self.assertEqual(outputs["regressed"], "false")
        self.assertEqual(badge, published)

    def test_missing_domain_exits_nonzero(self):
        self.assertEqual(c.main(["--domain", ""], resolver(GOOD)), 2)


if __name__ == "__main__":
    unittest.main()
