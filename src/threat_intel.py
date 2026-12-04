
import json
import urllib.request
import urllib.parse
import urllib.error

API_URL = "https://phishunt.io/api/v1/analyze"


def check_url(url):

    params = urllib.parse.urlencode({"url": url})
    request_url = f"{API_URL}?{params}"

    request = urllib.request.Request(
        request_url,
        headers={
            "User-Agent": "PhishGuard/3.1 Security Research Tool"
        }
    )

    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return json.loads(response.read().decode("utf-8"))

    except urllib.error.HTTPError as error:
        return {
            "error": f"API HTTP error: {error.code}"
        }

    except urllib.error.URLError as error:
        return {
            "error": f"Network error: {error.reason}"
        }

    except (TimeoutError, OSError) as error:
        return {
            "error": f"Connection error: {error}"
        }

    except (json.JSONDecodeError, UnicodeDecodeError):
        return {
            "error": "Invalid API response"
        }


def display_url_report(url, data):

    print("\nURL:", url)
    print("-" * 40)

    if not data:
        print("Threat intelligence unavailable")
        return

    if "error" in data:
        print("Lookup failed:", data["error"])
        return

    live = data.get("live_analysis") or {}
    known = data.get("known") or {}
    probability = data.get("probability") or {}
    feeds = data.get("external_feeds") or {}

    print("Verdict:", data.get("verdict", "Unknown"))
    print("Confidence:", data.get("verdict_confidence", "Unknown"))

    print(
        "URL Risk:",
        live.get("url_risk", "Unknown")
    )

    print(
        "URL Risk Score:",
        live.get("url_risk_score", "Unknown"),
        "/100"
    )

    print(
        "Active Feed:",
        known.get("in_active_feed", "Unknown")
    )

    print(
        "Previously Active:",
        known.get("previously_active", "Unknown")
    )

    print(
        "OpenPhish:",
        feeds.get("openphish", "Unknown")
    )

    print(
        "PhishTank:",
        feeds.get("phishtank", "Unknown")
    )

    print(
        "Estimated Malicious Probability:",
        probability.get("percent", "Unavailable")
    )

    print(
        "Coverage:",
        probability.get("coverage", "Unknown")
    )

    print("Verdict Explanation:")

    reasons = data.get("verdict_basis") or []

    if reasons:
        for reason in reasons:
            print("-", reason)
    else:
        print("- No explanation provided")

    print("Note: No evidence does not mean safe.")

if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python src/threat_intel.py <URL>")
        sys.exit(1)

    url = sys.argv[1]

    print("\nConnecting to Phishunt...")
    print("Investigating:", url)

    result = check_url(url)

    display_url_report(url, result)
    
    