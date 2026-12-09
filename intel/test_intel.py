# Offline tests for intel_service.py (no network: HTTP and DNS are replaced by fakes).
# Run from the intel folder:  python test_intel.py

import json
import os
import tempfile
from datetime import date, datetime, timedelta, timezone

import intel_service as intel


def test_parse_list_formats():
    text = "\n".join([
        "# FireHOL comment", "; Spamhaus comment", "1.2.3.4", "10.0.0.0/8", "5.6.7.0/24 ; SBL123",
        '{"cidr": "192.0.2.0/24", "sblid": "SBL1"}', '{"type": "metadata"}', "not an ip", "2001:db8::/32", ""])
    networks = [str(n) for n in intel.parse_list(text)]
    assert networks == ["1.2.3.4/32", "10.0.0.0/8", "5.6.7.0/24", "192.0.2.0/24", "2001:db8::/32"]


def test_ip_set_lookup():
    found = intel.IpSet(intel.parse_list("10.0.0.0/8\n10.1.0.0/16\n1.2.3.4\n1.2.3.5\n2001:db8::/32"))
    assert "10.200.1.1" in found and "1.2.3.5" in found and "1.2.3.6" not in found
    assert "11.0.0.0" not in found and "2001:db8::1" in found and "2001:db9::1" not in found
    assert len(found.starts[4]) == 2   # 10/8 swallowed 10.1/16; 1.2.3.4 and .5 merged


def test_budget():
    clock = [100.0]
    slept = []
    budget = intel.Budget(per_day=2, pause=5)
    take = lambda day: budget.take(clock=lambda: clock[0], sleep=lambda s: slept.append(s), today=day)
    assert take(date(2026, 12, 7)) and take(date(2026, 12, 7)) and not take(date(2026, 12, 7))
    assert slept == [5]                     # the second request waited for the pause
    assert take(date(2026, 12, 8))          # a new day, a new budget


def test_fcrdns():
    def reverse(ip):
        return {"80.82.77.33": ("sky.census.shodan.io.", [], [ip]),
                "6.6.6.6": ("fake.shodan.io", [], [ip]), "7.7.7.7": ("host.example.net", [], [ip])}[ip]

    def forward(name, port):
        address = {"sky.census.shodan.io": "80.82.77.33", "fake.shodan.io": "1.1.1.1"}[name]
        return [(2, 1, 6, "", (address, 0))]

    assert intel.fcrdns("80.82.77.33", reverse, forward) == {
        "hostname": "sky.census.shodan.io", "verified": True, "actor": "shodan"}
    # PTR says shodan, but the name does not resolve back to the IP: not trusted
    assert intel.fcrdns("6.6.6.6", reverse, forward)["verified"] is False
    assert intel.fcrdns("7.7.7.7", reverse, forward) == {"hostname": "host.example.net", "verified": False,
                                                         "actor": None}

    def broken(ip):
        raise OSError("no PTR")
    assert intel.fcrdns("8.8.8.8", broken, forward)["hostname"] is None


def test_abuse_categories():
    assert intel.abuse_categories(["brute_force"]) == [18]
    assert intel.abuse_categories(["login_success", "download_attempt", "cron_persistence"]) == [15, 18]
    assert intel.abuse_categories(["web_sql_injection", "web_env_probe"]) == [16, 21]
    assert intel.abuse_categories(["port_probe"]) == [14]
    assert intel.abuse_categories([]) == []


def test_cycle_uses_the_cache_and_posts_back():
    calls = []

    def fake_http_json(url, method="GET", headers=None, data=None, limit=None):
        calls.append((method, url))
        assert headers["Authorization"] == "Bearer t"
        if url.endswith("/api/intel/results"):
            body = json.loads(data)
            fake_http_json.posted.append(body["results"])
            return 200, {"accepted": len(body["results"]), "rejected": 0}
        return 200, {"items": [{"kind": "ip", "value": "80.82.77.33", "block": True, "rules": ["port_probe"]},
                               {"kind": "url", "value": "http://45.155.205.233/x.arm7"}, "junk"]}
    fake_http_json.posted = []

    saved = (intel.http_json, intel.INTEL_TOKEN, intel.USE_LISTS, intel.USE_DSHIELD, intel.USE_FCRDNS,
             intel.IP_SOURCES)
    intel.http_json, intel.INTEL_TOKEN = fake_http_json, "t"
    intel.USE_LISTS = intel.USE_DSHIELD = intel.USE_FCRDNS = False
    intel.IP_SOURCES = [("greynoise", lambda: True, lambda ip: {"classification": "benign", "name": "Shodan.io"})]
    try:
        with tempfile.TemporaryDirectory() as folder:
            cache = intel.Cache(os.path.join(folder, "cache.json"))
            lists = intel.Lists()
            lists.sets["blocklist_de"] = intel.IpSet(intel.parse_list("80.82.77.0/24"))
            now = datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc)
            assert intel.cycle(cache, lists, now) == 2
            first = fake_http_json.posted[-1][0]
            assert first["sources"] == {"lists": {"blocklist_de": True},
                                        "greynoise": {"classification": "benign", "name": "Shodan.io"}}
            # an hour later (e.g. the engine restarted): answered from the cache, no source is asked again
            intel.IP_SOURCES = [("greynoise", lambda: True, lambda ip: 1 / 0)]
            assert intel.cycle(cache, lists, now + timedelta(hours=1)) == 2
            assert fake_http_json.posted[-1][0]["sources"] == first["sources"]
            # the cache file survives a restart of the intel container
            assert intel.Cache(os.path.join(folder, "cache.json")).fresh(
                {"kind": "ip", "value": "80.82.77.33"}, now + timedelta(hours=2)) is not None
    finally:
        (intel.http_json, intel.INTEL_TOKEN, intel.USE_LISTS, intel.USE_DSHIELD, intel.USE_FCRDNS,
         intel.IP_SOURCES) = saved


if __name__ == "__main__":
    tests = [test_parse_list_formats, test_ip_set_lookup, test_budget, test_fcrdns, test_abuse_categories,
             test_cycle_uses_the_cache_and_posts_back]
    forgotten = [name for name, item in globals().items() if name.startswith("test_") and item not in tests]
    assert not forgotten, forgotten
    for test in tests:
        test()
        print(f"OK  {test.__name__}")
    print(f"\nAll {len(tests)} tests passed.")
