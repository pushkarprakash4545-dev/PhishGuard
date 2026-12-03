
import sys
import json
import urllib.request
import urllib.parse
import urllib.error


API_URL = "https://phishunt.io/api/v1/analyze"


def check_url(url):

    print("\nConnecting to Phishunt...")
    print("Investigating:", url)

    params = urllib.parse.urlencode({"url": url})
    request_url = f"{API_URL}?{params}"

    request = urllib.request.Request(
        request_url,
        headers={
            "User-Agent": "PhishGuard/3.0 Security Research Tool"
        }
    )

    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            data = json.loads(response.read().decode("utf-8"))

        return data

    except urllib.error.HTTPError as error:
        print("API HTTP error:", error.code)
    except urllib.error.URLError as error:
        print("Network error:", error.reason)
    except TimeoutError:
        print("API request timed out.")
    except json.JSONDecodeError:
        print("Invalid JSON response received.")
    except Exception as error:
        print("Unexpected error:", error)

    return None


def display_report(data):

    if not data:
        print("Threat intelligence lookup unsuccessful.")
        return

    verdict = data.get("verdict", "not_assessed")
    confidence = data.get("verdict_confidence", "unknown")

    live_analysis = data.get("live_analysis") or {}
    known = data.get("known") or {}
    feeds = data.get("external_feeds") or {}
    probability = data.get("probability") or {}

    print("\n" + "=" * 45)
    print("       PHISHGUARD THREAT INTELLIGENCE")
    print("=" * 45)

    print("\nDomain:", (data.get("query") or {}).get("host", "Unknown"))

    print("\nThreat Assessment")
    print("-" * 30)

    print("Verdict:", verdict)
    print("Confidence:", confidence)

    print(
        "URL Risk:",
        live_analysis.get("url_risk", "Unknown")
    )

    print(
        "URL Risk Score:",
        live_analysis.get("url_risk_score", "Unknown"),
        "/100"
    )

    print("\nKnown Threat Intelligence")
    print("-" * 30)

    print(
        "Active Feed:",
        known.get("in_active_feed", "Unknown")
    )

    print(
        "Previously Active:",
        known.get("previously_active", "Unknown")
    )

    print("\nExternal Feeds")
    print("-" * 30)

    print("OpenPhish:", feeds.get("openphish", "Unknown"))
    print("PhishTank:", feeds.get("phishtank", "Unknown"))
    print("Feeds Status:", feeds.get("status", "Unknown"))

    print("\nProbability Information")
    print("-" * 30)

    print(
        "Estimated Malicious Probability:",
        probability.get("percent", "Unavailable"),
        "%"
    )

    print(
        "Coverage:",
        probability.get("coverage", "Unknown")
    )

    print("\nVerdict Explanation")

    for reason in data.get("verdict_basis", []):
        print("-", reason)

    print("\nImportant: No evidence does not mean safe.")
    print("Check coverage and confidence before drawing conclusions.")

    print("\n" + "=" * 45)


if __name__ == "__main__":

    if len(sys.argv) < 2:
        print("Usage: python src/threat_intel.py <URL>")
        sys.exit(1)

    submitted_url = sys.argv[1]

    result = check_url(submitted_url)

    display_report(result)
