
import httpx

from app.config import settings


URLHAUS_API = "https://urlhaus-api.abuse.ch/v1/url/"


async def check_reputation(url: str) -> dict:
    if not settings.URLHAUS_AUTH_KEY:
        return {
            "status": "unavailable",
            "message": "URLhaus API key is not configured."
        }

    headers = {
        "Auth-Key": settings.URLHAUS_AUTH_KEY,
        "User-Agent": "ThreatScope/1.0"
    }

    timeout = httpx.Timeout(
        connect=5.0,
        read=10.0,
        write=5.0,
        pool=5.0
    )

    try:
        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,
            trust_env=False
        ) as client:

            response = await client.post(
                URLHAUS_API,
                data={"url": url},
                headers=headers
            )

            response.raise_for_status()
            data = response.json()

        query_status = data.get("query_status")

        if query_status == "ok":
            return {
                "status": "known_malicious",
                "message": "URLhaus reports a matching malicious URL."
            }

        if query_status == "no_results":
            return {
                "status": "no_match",
                "message": "No matching URL was found in URLhaus."
            }

        return {
            "status": "unavailable",
            "message": "URLhaus returned an inconclusive response."
        }

    except httpx.TimeoutException:
        return {
            "status": "unavailable",
            "message": "URLhaus lookup timed out."
        }

    except httpx.HTTPStatusError:
        return {
            "status": "unavailable",
            "message": "URLhaus returned an HTTP error."
        }

    except (httpx.HTTPError, ValueError):
        return {
            "status": "unavailable",
            "message": "URLhaus service could not be reached or returned invalid data."
        }
