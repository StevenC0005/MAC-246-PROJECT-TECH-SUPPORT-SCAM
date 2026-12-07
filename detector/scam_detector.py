
import re


# Rules used to identify suspicious language.
# Each category contributes points only once.

RULES = {
    "urgency": {
        "weight": 20,
        "patterns": [
            r"\bimmediately\b",
            r"\bact now\b",
            r"\burgent\b",
            r"\bimmediate action is required\b"
        ]
    },
    "fear": {
        "weight": 20,
        "patterns": [
            r"\bcomputer is infected\b",
            r"\bcritical virus\b",
            r"\bprevent damage\b",
            r"\bcritical security problem\b"
        ]
    },
    "remote_access": {
        "weight": 25,
        "patterns": [
            r"\bremote access\b",
            r"\bremote control\b",
            r"\binstall remote software\b"
        ]
    },
    "payment": {
        "weight": 25,
        "patterns": [
            r"\bpayment required\b",
            r"\bcredit card\b",
            r"\brepair fee\b"
        ]
    },
    "false_authority": {
        "weight": 10,
        "patterns": [
            r"\bofficial support\b",
            r"\bsupport technician\b",
            r"\bsecurity department\b"
        ]
    }
}


SUPPORT_PHONE = re.compile(
    r"\b(?:call|contact)\s+(?:technical\s+)?support\s*(?:at\s+)?[:\s]*"
    r"(?:\+?1[ .-]?)?(?:\(\d{3}\)|\d{3})[ .-]?\d{3}[ .-]?\d{4}\b",
    re.IGNORECASE,
)
VIRUS_WARNING = re.compile(r"\b(?:virus|malware|infection|infected)\b", re.IGNORECASE)


def analyze_message(message):
    """
    Analyze text for simulated tech support scam indicators.

    Returns:
        {
            "score": int,
            "classification": str,
            "indicators": list[str]
        }
    """

    if not isinstance(message, str):
        raise TypeError("Message must be a string")

    message = " ".join(message.split())
    score = 0
    indicators = []

    for category, rule in RULES.items():

        matched = any(
            re.search(pattern, message, re.IGNORECASE)
            for pattern in rule["patterns"]
        )

        if matched:
            score += rule["weight"]
            indicators.append(category)

    # A virus warning paired with a support callback warrants review.
    if VIRUS_WARNING.search(message) and SUPPORT_PHONE.search(message):
        indicators.append("virus_warning_with_support_phone")
        score = max(score, 40)

    score = min(score, 100)

    if (
        score >= 40
        or "remote_access" in indicators
        or "payment" in indicators
    ):
        classification = "Suspicious"
    else:
        classification = "Not flagged"

    return {
        "score": score,
        "classification": classification,
        "indicators": indicators
    }


def main():
    print("====================================")
    print(" MAC246 TECH SUPPORT SCAM DETECTOR")
    print("====================================")
    print("Enter a message to analyze.")
    print("Type 'exit' to quit.")

    while True:
        message = input("\nEnter message: ")

        if message.strip().lower() == "exit":
            print("Exiting detector.")
            break

        result = analyze_message(message)

        print("\n--- Analysis Results ---")
        print("Risk score:", result["score"], "/100")
        print("Classification:", result["classification"])
        print("Detected indicators:", result["indicators"])


if __name__ == "__main__":
    main()
