from typing import Any, Dict, List
import httpx
from app.config import get_settings


async def lookup_threat_intel(indicators: List[str]) -> Dict[str, Any]:
    """
    Query external threat intelligence (AbuseIPDB) when THREAT_INTEL_API_KEY is configured.
    Never fabricates threat intelligence: returns 'no intel available' when no key exists,
    and labels every observation strictly as 'Verified external' or 'Unverified observation'.
    """
    settings = get_settings()
    api_key = settings.THREAT_INTEL_API_KEY.strip()
    unique_iocs = [i for i in dict.fromkeys(indicators) if i][:5]

    if not api_key:
        return {
            "status": "no intel available",
            "provenance": "Unverified observation",
            "message": "no intel available (THREAT_INTEL_API_KEY is not configured).",
            "indicators_checked": len(unique_iocs),
            "observations": [
                {
                    "indicator": f"[IP_{idx + 1}]",
                    "label": "Unverified observation",
                    "detail": "no intel available — observed in local logs only.",
                }
                for idx, _ in enumerate(unique_iocs)
            ],
        }

    observations: List[Dict[str, Any]] = []
    any_verified = False

    async with httpx.AsyncClient(timeout=10.0) as client:
        for idx, ip in enumerate(unique_iocs):
            try:
                resp = await client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    headers={"Key": api_key, "Accept": "application/json"},
                    params={"ipAddress": ip, "maxAgeInDays": "90"},
                )
                if resp.status_code == 200:
                    data = resp.json().get("data", {})
                    score = data.get("abuseConfidenceScore", 0)
                    reports = data.get("totalReports", 0)
                    any_verified = True
                    observations.append(
                        {
                            "indicator": f"[IP_{idx + 1}]",
                            "label": "Verified external",
                            "detail": f"AbuseIPDB confidence={score}%, totalReports={reports}.",
                        }
                    )
                else:
                    observations.append(
                        {
                            "indicator": f"[IP_{idx + 1}]",
                            "label": "Unverified observation",
                            "detail": f"External intel provider returned HTTP {resp.status_code}.",
                        }
                    )
            except Exception:
                observations.append(
                    {
                        "indicator": f"[IP_{idx + 1}]",
                        "label": "Unverified observation",
                        "detail": "External intel lookup failed; treating as local observation only.",
                    }
                )

    return {
        "status": "intel_checked" if any_verified else "no intel available",
        "provenance": "Verified external" if any_verified else "Unverified observation",
        "message": (
            "External threat intelligence queried."
            if any_verified
            else "no intel available from external provider."
        ),
        "indicators_checked": len(unique_iocs),
        "observations": observations,
    }
