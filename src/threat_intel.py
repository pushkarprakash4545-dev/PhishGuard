
import json
import re
import ipaddress
import urllib.request
import urllib.parse
import urllib.error
from urllib.parse import urlsplit


API_URL = "https://phishunt.io/api/v1/analyze"


def validate_url(url):
    """Validate an absolute HTTP or HTTPS URL."""

    if not isinstance(url, str) or not url.strip():
        return False

    url = url.strip()

    # Reject whitespace and control characters.
    if any(character.isspace() or ord(character) < 32 for character in url):
        return False

    try:
        parsed = urlsplit(url)

        # Only allow HTTP and HTTPS.
        if parsed.scheme.lower() not in ("http", "https"):
            return False

        # Require an absolute URL with a hostname.
        if not parsed.netloc or not parsed.hostname:
            return False

        # Reject embedded usernames and passwords.
        if parsed.username is not None or parsed.password is not None:
            return False

        hostname = parsed.hostname

        # Validate IP addresses.
        try:
            ipaddress.ip_address(hostname)

        except ValueError:

            # Validate internationalized domain names.
            try:
                hostname = hostname.encode("idna").decode("ascii")
            except UnicodeError:
                return False

            hostname = hostname.rstrip(".")

            if not hostname or len(hostname) > 253:
                return False

            labels = hostname.split(".")

            for label in labels:

                if (
                    not label
                    or len(label) > 63
                    or not re.fullmatch(
                        r"[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?",
                        label
                    )
                ):
                    return False

        # Validate the port.
        if parsed.port is not None:
            if not 1 <= parsed.port <= 65535:
                return False

        return True

    except (ValueError, UnicodeError):
        return False


def check_url(url):

    if not validate_url(url):
        return {
            "error": "Invalid URL. Please provide a valid HTTP or HTTPS URL."
        }

    url = url.strip()

    params = urllib.parse.urlencode({"url": url})
    request_url = f"{API_URL}?{params}"

    request = urllib.request.Request(
        request_url,
        headers={
            "User-Agent": "PhishGuard/3.2 Security Research Tool"
        }
    )

    try:
        with urllib.request.urlopen(request, timeout=20) as response:

            response_data = response.read().decode("utf-8")
            result = json.loads(response_data)

            if not isinstance(result, dict):
                return {
                    "error": "Unexpected API response format"
                }

            return result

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

    if not isinstance(data, dict) or not data:
        print("Threat intelligence unavailable")
        return

    if "error" in data:
        print("Lookup failed:", data["error"])
        return

    # Safely retrieve nested API information.
    live = data.get("live_analysis")
    known = data.get("known")
    probability = data.get("probability")
    feeds = data.get("external_feeds")

    live = live if isinstance(live, dict) else {}
    known = known if isinstance(known, dict) else {}
    probability = probability if isinstance(probability, dict) else {}
    feeds = feeds if isinstance(feeds, dict) else {}

    print("Verdict:", data.get("verdict", "Unknown"))

    print(
        "Confidence:",
        data.get("verdict_confidence", "Unknown")
    )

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

    print("\nVerdict Explanation:")

    reasons = data.get("verdict_basis")

    if isinstance(reasons, list) and reasons:
        for reason in reasons:
            print("-", reason)
    else:
        print("- No explanation provided")

    print("\nNote: No evidence does not mean safe.")


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 2:
        print("Usage: python src/threat_intel.py <URL>")
        sys.exit(1)

    url = sys.argv[1]

    print("\nConnecting to Phishunt...")
    print("Investigating:", url)

    result = check_url(url)

    display_url_report(url, result)
