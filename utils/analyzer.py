import re
from typing import Dict, List, Optional


NAME_HINTS = {
    "i am",
    "i'm",
    "my name is",
    "this is",
    "name:",
    "signed,",
    "regards,",
    "from",
}

LOCATION_KEYWORDS = [
    "live in",
    "based in",
    "from",
    "located in",
    "moving to",
    "address",
    "street",
    "road",
    "avenue",
    "city",
]


def extract_names(text: str) -> List[str]:
    candidates = set()

    for pattern in [
        r"(?:my name is|i am|i'm|this is)\s+([A-Z][a-z]+(?:\s[A-Z][a-z]+){0,2})",
        r"(?:name:)\s*([A-Z][a-z]+(?:\s[A-Z][a-z]+){0,2})",
        r"(?:regards,|signed,)\s*([A-Z][a-z]+(?:\s[A-Z][a-z]+){0,2})",
    ]:
        for match in re.findall(pattern, text, flags=re.IGNORECASE):
            cleaned = " ".join(part.capitalize() for part in match.split())
            if len(cleaned) > 2:
                candidates.add(cleaned)

    return sorted(candidates)


def extract_phones(text: str) -> List[str]:
    pattern = r"(?:(?:\+?\d{1,3}[\s-]?)?(?:\(?\d{3}\)?[\s-]?)\d{3}[\s-]?\d{4})"
    return sorted(set(re.findall(pattern, text)))


def extract_emails(text: str) -> List[str]:
    pattern = r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
    return sorted(set(re.findall(pattern, text)))


def extract_dates_of_birth(text: str) -> List[str]:
    patterns = [
        r"(?:dob|date of birth|born on|birthday)\s*[:\-]?\s*((?:0?[1-9]|[12]\d|3[01])[\/\-](?:0?[1-9]|1[0-2])[\/\-](?:19\d{2}|20\d{2}))",
        r"(?:dob|date of birth|born on|birthday)\s*[:\-]?\s*((?:0?[1-9]|1[0-2])[\/\-](?:0?[1-9]|[12]\d|3[01])[\/\-](?:19\d{2}|20\d{2}))",
        r"(?:dob|date of birth|born on|birthday)\s*[:\-]?\s*([A-Za-z]{3,9}\s\d{1,2},\s(?:19\d{2}|20\d{2}))",
    ]

    found = set()
    for pattern in patterns:
        found.update(re.findall(pattern, text, flags=re.IGNORECASE))
    return sorted(found)


def extract_locations(text: str) -> List[str]:
    candidates = set()
    for pattern in [
        r"(?:live in|based in|from|located in|moving to)\s+([A-Z][a-zA-Z]+(?:[\s,][A-Z][a-zA-Z]+){0,3})",
        r"((?:\d{1,5}\s)?[A-Z][a-zA-Z]+\s(?:Street|St|Road|Rd|Avenue|Ave|Lane|Ln|Boulevard|Blvd))",
    ]:
        for match in re.findall(pattern, text, flags=re.IGNORECASE):
            candidates.add(match.strip())
    return sorted(candidates)


def summarize_alerts(extracted: Dict[str, List[str]]) -> List[str]:
    alerts = []
    if extracted["names"]:
        alerts.append("Identity clues detected. A real name can anchor social engineering attacks.")
    if extracted["phones"]:
        alerts.append("Phone number exposed. This can enable smishing, vishing, or account recovery abuse.")
    if extracted["emails"]:
        alerts.append("Email address exposed. Public emails can attract phishing, credential stuffing, and spam campaigns.")
    if extracted["dates_of_birth"]:
        alerts.append("Date of birth found. Birth dates are frequently used in verification and password resets.")
    if extracted["locations"]:
        alerts.append("Location details identified. Physical location can be combined with identity for stalking or impersonation.")
    if not alerts:
        alerts.append("Low direct exposure detected, but context can still be used for profiling.")
    return alerts


def calculate_risk_score(extracted: Dict[str, List[str]], text: str, image_present: bool) -> int:
    score = 8
    score += min(len(text) // 25, 12)

    weights = {
        "names": 18,
        "phones": 28,
        "emails": 16,
        "dates_of_birth": 26,
        "locations": 20,
    }

    for key, weight in weights.items():
        if extracted[key]:
            score += weight
            score += min((len(extracted[key]) - 1) * 6, 12)

    if image_present:
        score += 8

    if len([key for key, value in extracted.items() if value]) >= 3:
        score += 10

    return max(0, min(score, 100))


def build_attack_simulation(extracted: Dict[str, List[str]], risk_score: int) -> List[Dict[str, str]]:
    name = extracted["names"][0] if extracted["names"] else "the target"
    location = extracted["locations"][0] if extracted["locations"] else "their local area"
    phone = extracted["phones"][0] if extracted["phones"] else "their contact channel"
    email = extracted["emails"][0] if extracted["emails"] else "their inbox"

    collection = (
        f"An attacker collects the shared post, links it to {name}, and copies exposed contact or identity details."
    )
    profiling = (
        f"They correlate the details with public records and social profiles around {location}, building a believable profile."
    )

    if risk_score >= 75:
        execution = (
            f"Using {phone}, {email}, and the profile they built, the attacker launches a targeted phishing or account recovery scam with convincing personal context."
        )
    elif risk_score >= 45:
        execution = (
            "The attacker uses the clues to craft a personalized scam message, fake support call, or identity-verification lure."
        )
    else:
        execution = (
            "The attacker adds the clues to a long-term profile, waiting for more leaks before attempting abuse."
        )

    return [
        {"phase": "1. Data Collection", "details": collection},
        {"phase": "2. Profile Building", "details": profiling},
        {"phase": "3. Attack Execution", "details": execution},
    ]


def build_attacker_view(extracted: Dict[str, List[str]], risk_score: int) -> Dict[str, object]:
    profile = {
        "identity_anchor": extracted["names"][0] if extracted["names"] else "Unknown identity",
        "contact_vector": extracted["phones"][0] if extracted["phones"] else "No direct phone contact found",
        "email_vector": extracted["emails"][0] if extracted["emails"] else "No public email found",
        "location_signal": extracted["locations"][0] if extracted["locations"] else "No precise location found",
        "age_signal": extracted["dates_of_birth"][0] if extracted["dates_of_birth"] else "No birth date found",
    }

    strategies = []
    if extracted["phones"]:
        strategies.append("Send a fake urgent SMS that references the exposed personal details.")
    if extracted["emails"]:
        strategies.append("Launch a phishing email that mirrors the victim's real-world context or contacts.")
    if extracted["dates_of_birth"]:
        strategies.append("Abuse date-of-birth data in weak account verification flows.")
    if extracted["locations"]:
        strategies.append("Create location-specific lures such as delivery, banking, or event notifications.")
    if extracted["names"]:
        strategies.append("Search for matching social accounts and enrich the victim profile.")
    if not strategies:
        strategies.append("Wait for additional public posts to complete the profile before acting.")

    threat_level = "High" if risk_score >= 75 else "Moderate" if risk_score >= 45 else "Low"

    return {
        "profile": profile,
        "threat_level": threat_level,
        "strategies": strategies,
    }


def build_safe_version(text: str, extracted: Dict[str, List[str]]) -> str:
    safe_text = text

    for name in extracted["names"]:
        safe_text = re.sub(re.escape(name), "[name removed]", safe_text, flags=re.IGNORECASE)
    for phone in extracted["phones"]:
        safe_text = safe_text.replace(phone, "[phone removed]")
    for email in extracted["emails"]:
        safe_text = re.sub(re.escape(email), "[email removed]", safe_text, flags=re.IGNORECASE)
    for dob in extracted["dates_of_birth"]:
        safe_text = re.sub(re.escape(dob), "[date removed]", safe_text, flags=re.IGNORECASE)
    for location in extracted["locations"]:
        safe_text = re.sub(re.escape(location), "[location generalized]", safe_text, flags=re.IGNORECASE)

    safe_text = re.sub(r"\s{2,}", " ", safe_text).strip()
    return safe_text or "No safe rewrite needed."


def generate_tips(extracted: Dict[str, List[str]]) -> List[str]:
    tips = []

    if extracted["names"]:
        tips.append("Avoid pairing your full name with contact or location details in public posts.")
    if extracted["phones"]:
        tips.append("Avoid sharing phone numbers publicly unless there is a clear need.")
    if extracted["emails"]:
        tips.append("Use alias emails for public signups, forms, or visible profiles.")
    if extracted["dates_of_birth"]:
        tips.append("Do not expose your full date of birth online unless absolutely required.")
    if extracted["locations"]:
        tips.append("Generalize your location to a city or region instead of a precise address.")
    if not tips:
        tips.append("Keep reviewing context clues before posting, because small details can still build a profile over time.")

    return tips


def build_detected_data(extracted: Dict[str, List[str]]) -> Dict[str, List[Dict[str, str]]]:
    return {
        "names": [{"value": item, "type": "name"} for item in extracted["names"]],
        "phones": [{"value": item, "type": "phone"} for item in extracted["phones"]],
        "emails": [{"value": item, "type": "email"} for item in extracted["emails"]],
        "dates_of_birth": [{"value": item, "type": "dob"} for item in extracted["dates_of_birth"]],
        "locations": [{"value": item, "type": "location"} for item in extracted["locations"]],
    }


def analyze_content(text: str, image: Optional[object] = None) -> Dict[str, object]:
    extracted = {
        "names": extract_names(text),
        "phones": extract_phones(text),
        "emails": extract_emails(text),
        "dates_of_birth": extract_dates_of_birth(text),
        "locations": extract_locations(text),
    }

    image_present = bool(image and getattr(image, "filename", ""))
    risk_score = calculate_risk_score(extracted, text, image_present)
    alerts = summarize_alerts(extracted)
    attack_simulation = build_attack_simulation(extracted, risk_score)
    attacker_view = build_attacker_view(extracted, risk_score)
    safe_version = build_safe_version(text, extracted)
    tips = generate_tips(extracted)
    detected_data = build_detected_data(extracted)

    breakdown = {
        "Identity": 20 if extracted["names"] else 5,
        "Contact": 30 if (extracted["phones"] or extracted["emails"]) else 4,
        "DOB": 25 if extracted["dates_of_birth"] else 3,
        "Location": 18 if extracted["locations"] else 4,
        "Context": min(len(text) // 18, 20),
    }

    return {
        "extracted_data": extracted,
        "detected_data": detected_data,
        "risk_score": risk_score,
        "alerts": alerts,
        "tips": tips,
        "attack_simulation": attack_simulation,
        "attacker_view": attacker_view,
        "safe_version": safe_version,
        "breakdown": breakdown,
        "image_notice": "Image uploaded. OCR is not enabled in this lightweight demo." if image_present else "",
    }
