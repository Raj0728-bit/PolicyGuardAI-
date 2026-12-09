import os
import re
import json
from typing import List, Optional
from pydantic import BaseModel, Field
import chromadb
from google import genai
from google.genai import types
from dotenv import load_dotenv

load_dotenv()

MODEL_NAME = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
CHROMA_PATH = os.getenv("CHROMA_STORE_PATH", "./chroma_store")

POLICY_CATEGORIES = [
    "Privacy Policy",
    "Terms of Service",
    "HR & Employment",
    "Compliance & Regulatory",
    "Insurance Policy",
    "Information Security",
    "Financial & Billing",
    "Legal & Contracts",
]


def _get_gemini_client() -> Optional[genai.Client]:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key or api_key in {"your_gemini_api_key_here", "replace_me", "demo"}:
        return None
    return genai.Client(api_key=api_key)


# Lazy/safe ChromaDB initialization
_chroma_client = None
_collection = None


def get_collection():
    global _chroma_client, _collection
    if _collection is None:
        _chroma_client = chromadb.PersistentClient(path=CHROMA_PATH)
        _collection = _chroma_client.get_or_create_collection(name="policyguard_chunks")
    return _collection


class RedFlag(BaseModel):
    clause_summary: str
    severity: str = Field(description="Low, Medium, or High")
    explanation: str
    recommendation: str = Field(default="Review this clause with legal/compliance before accepting.")
    quote: str = Field(default="")


class RiskDimensions(BaseModel):
    data_monetization: int = Field(default=15, ge=0, le=100)
    legal_waivers: int = Field(default=15, ge=0, le=100)
    billing_traps: int = Field(default=10, ge=0, le=100)
    unilateral_control: int = Field(default=15, ge=0, le=100)
    retention_telemetry: int = Field(default=15, ge=0, le=100)


class PolicyAnalysisSchema(BaseModel):
    category: str = Field(description=f"One of: {', '.join(POLICY_CATEGORIES)}")
    risk_score: int = Field(ge=0, le=100, description="0 = safest, 100 = highest risk")
    risk_level: str = Field(description="Low, Medium, or High")
    executive_summary: str
    key_obligations: List[str]
    red_flags: List[RedFlag]
    important_deadlines: List[str]
    data_sharing_practices: str
    compliance_frameworks: List[str] = Field(default_factory=list)
    suggested_questions: List[str] = Field(default_factory=list)
    risk_dimensions: Optional[RiskDimensions] = None


class PolicyComparisonSchema(BaseModel):
    safer_policy: str = Field(description="Policy A, Policy B, or Equivalent")
    risk_delta_summary: str
    data_privacy_diff: str
    user_rights_diff: str
    liability_termination_diff: str
    billing_renewal_diff: str
    detailed_comparison: str


def chunk_text(text: str, chunk_size: int = 1200, overlap: int = 200) -> List[str]:
    if not text:
        return []
    chunks = []
    start = 0
    step = max(200, chunk_size - overlap)
    while start < len(text):
        end = start + chunk_size
        piece = text[start:end].strip()
        if piece:
            chunks.append(piece)
        start += step
    return chunks


def index_document_chunks(user_id: str, doc_id: str, text: str) -> int:
    chunks = chunk_text(text)
    if not chunks:
        return 0
    try:
        collection = get_collection()
        ids = [f"{doc_id}_chunk_{i}" for i in range(len(chunks))]
        metadatas = [
            {"user_id": user_id, "doc_id": doc_id, "chunk_index": i}
            for i in range(len(chunks))
        ]
        collection.upsert(documents=chunks, ids=ids, metadatas=metadatas)
    except Exception:
        # Fallback: Q&A will still work over decrypted text chunks if embedding model is offline
        pass
    return len(chunks)


def delete_document_chunks(doc_id: str):
    try:
        collection = get_collection()
        collection.delete(where={"doc_id": doc_id})
    except Exception:
        pass


# --- Deterministic Local Heuristic Engine (used when GEMINI_API_KEY is unset or unavailable) ---
_CATEGORY_KEYWORDS = {
    "Privacy Policy": [
        "privacy policy", "personal data", "personal information", "privacy",
        "cookies", "gdpr", "ccpa", "cpra", "data broker", "third-party",
        "third party", "data sharing", "data controller", "sell your personal",
    ],
    "Terms of Service": ["terms of service", "terms of use", "acceptable use", "account termination", "license grant", "arbitration"],
    "HR & Employment": ["employee", "employment", "pto", "leave", "workplace", "compensation", "non-compete", "harassment"],
    "Compliance & Regulatory": ["compliance", "regulatory", "audit", "iso 27001", "soc 2", "hipaa", "finra", "retention"],
    "Insurance Policy": ["coverage", "deductible", "premium", "claim", "policyholder", "underwriter", "exclusion"],
    "Information Security": ["encryption", "vulnerability", "incident response", "access control", "mfa", "firewall", "breach"],
    "Financial & Billing": ["auto-renew", "subscription", "billing", "refund", "late fee", "chargeback", "invoice", "interest"],
    "Legal & Contracts": ["indemnify", "indemnification", "governing law", "jurisdiction", "force majeure", "confidentiality", "liability"],
}

_RED_FLAG_RULES = [
    (
        r"sell(?:s|ing)?\s+(?:your\s+)?(?:personal\s+)?(?:data|information)|monetize\s+(?:user\s+)?data|data\s+brokers",
        "Third-Party Data Selling / Monetization",
        "High",
        22,
        "The document contains language allowing user or personal data to be sold or shared with data brokers.",
        "Opt out via privacy controls or avoid submitting sensitive data.",
    ),
    (
        r"binding\s+arbitration|waive\s+(?:your\s+)?right\s+to\s+(?:a\s+)?(?:jury|class\s+action)|class[- ]action\s+waiver",
        "Mandatory Arbitration & Class-Action Waiver",
        "High",
        18,
        "Users waive their right to jury trials or class-action lawsuits in favor of mandatory arbitration.",
        "Check if an arbitration opt-out window (commonly 30 days) exists and exercise it in writing.",
    ),
    (
        r"auto(?:matic(?:ally)?)?[- ]?renew|recurring\s+charge|non-?refundable|no\s+refunds",
        "Automatic Renewal / Strict No-Refund Terms",
        "Medium",
        14,
        "Subscriptions may renew automatically with limited or no refund options after billing.",
        "Set calendar reminders before renewal deadlines and confirm cancellation instructions.",
    ),
    (
        r"modify\s+(?:these\s+)?terms\s+at\s+any\s+time|without\s+(?:prior\s+)?notice|sole\s+discretion",
        "Unilateral Modification Without Notice",
        "Medium",
        12,
        "The provider reserves broad unilateral rights to change terms or terminate access without advance notice.",
        "Archive a dated copy of the policy and watch for material change notifications.",
    ),
    (
        r"perpetual,\s*irrevocable|worldwide,\s*royalty-free\s+license|ai\s+training|train\s+(?:machine\s+learning|ai)\s+models",
        "Broad Content License / AI Training Rights",
        "High",
        16,
        "Uploaded content may be subject to a broad irrevocable license or used to train external AI models.",
        "Request enterprise zero-retention terms or refrain from uploading confidential IP.",
    ),
    (
        r"indemnify\s+and\s+hold\s+harmless|unlimited\s+liability|not\s+be\s+liable\s+for\s+any\s+(?:indirect|consequential)\s+damages",
        "One-Sided Indemnification / Liability Cap",
        "Medium",
        10,
        "Liability is heavily capped or shifted onto the user via broad indemnification clauses.",
        "Negotiate mutual indemnification and reasonable liability caps for commercial contracts.",
    ),
    (
        r"retain\s+(?:your\s+)?data\s+indefinitely|biometric|geolocation|precise\s+location",
        "Sensitive Biometric / Location or Indefinite Retention",
        "High",
        15,
        "Policy references sensitive biometric/location telemetry or indefinite retention periods.",
        "Disable optional location/biometric permissions and verify deletion rights.",
    ),
]


def _heuristic_analyze(redacted_text: str) -> dict:
    lower = redacted_text.lower()

    # Classify category (give extra weight to explicit document title/header cues in first 400 chars)
    opening = lower[:400]
    best_cat = "Legal & Contracts"
    best_hits = -1
    for cat, kws in _CATEGORY_KEYWORDS.items():
        hits = sum(lower.count(kw) for kw in kws)
        if cat.lower() in opening:
            hits += 4
        if hits > best_hits:
            best_hits = hits
            best_cat = cat

    # Detect red flags
    red_flags = []
    score = 18  # Baseline minimal policy complexity score
    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", redacted_text) if s.strip()]

    for pattern, summary, severity, weight, explanation, recommendation in _RED_FLAG_RULES:
        match = re.search(pattern, lower)
        if match:
            score += weight
            quote = ""
            for s in sentences:
                if re.search(pattern, s.lower()):
                    quote = s[:260]
                    break
            red_flags.append({
                "clause_summary": summary,
                "severity": severity,
                "explanation": explanation,
                "recommendation": recommendation,
                "quote": quote,
            })

    score = min(98, max(5, score))
    risk_level = "High" if score >= 70 else "Medium" if score >= 40 else "Low"

    # Obligations
    obligations = []
    for s in sentences:
        sl = s.lower()
        if any(k in sl for k in ["must ", "shall ", "agree to", "responsible for", "required to"]):
            if 25 <= len(s) <= 220:
                obligations.append(s)
        if len(obligations) >= 5:
            break
    if not obligations:
        obligations = ["Review user responsibilities and acceptable-use restrictions stated in the document."]

    # Deadlines
    deadlines = []
    for s in sentences:
        if re.search(r"\b\d+\s+(?:days?|hours?|months?|years?|business days)\b", s.lower()):
            if len(s) <= 220:
                deadlines.append(s)
        if len(deadlines) >= 4:
            break
    if not deadlines:
        deadlines = ["No explicit numeric notice or cancellation windows detected."]

    # Compliance frameworks
    frameworks = []
    for fw, pat in [
        ("GDPR", r"\bgdpr\b|general data protection"),
        ("CCPA / CPRA", r"\bccpa\b|\bcpra\b|california consumer"),
        ("HIPAA", r"\bhipaa\b|protected health information"),
        ("SOC 2", r"\bsoc\s?2\b"),
        ("ISO 27001", r"\biso\s?27001\b"),
        ("PCI-DSS", r"\bpci[- ]?dss\b"),
    ]:
        if re.search(pat, lower):
            frameworks.append(fw)

    has_third_party_sharing = bool(
        re.search(
            r"third[- ]part|affiliates|partners|subprocessor|analytics|data\s+brokers?|sell(?:s|ing)?\s+(?:your\s+)?(?:personal\s+)?(?:data|information)|monetize",
            lower,
        )
    )
    data_sharing = (
        "Third-party data sharing, monetization, or processor disclosures were identified in the text."
        if has_third_party_sharing
        else "No explicit third-party data-sharing clauses were detected in the scanned excerpt."
    )

    summary_lead = sentences[0][:240] if sentences else "Policy document parsed and indexed."
    exec_summary = (
        f"Classified as {best_cat} with a {risk_level} risk score ({score}/100) and "
        f"{len(red_flags)} flagged risk clause(s). Opening context: {summary_lead}"
    )

    dims = {
        "data_monetization": min(100, 15 + (65 if has_third_party_sharing else 0) + (15 if any("Selling" in f["clause_summary"] for f in red_flags) else 0)),
        "legal_waivers": min(100, 15 + (70 if any("Arbitration" in f["clause_summary"] or "Indemnification" in f["clause_summary"] for f in red_flags) else 0)),
        "billing_traps": min(100, 10 + (75 if any("Renewal" in f["clause_summary"] for f in red_flags) else 0)),
        "unilateral_control": min(100, 15 + (65 if any("Unilateral" in f["clause_summary"] or "License" in f["clause_summary"] for f in red_flags) else 0)),
        "retention_telemetry": min(100, 15 + (70 if any("Retention" in f["clause_summary"] or "Biometric" in f["clause_summary"] for f in red_flags) else 0)),
    }

    return {
        "category": best_cat,
        "risk_score": score,
        "risk_level": risk_level,
        "executive_summary": exec_summary,
        "key_obligations": obligations,
        "red_flags": red_flags,
        "important_deadlines": deadlines,
        "data_sharing_practices": data_sharing,
        "compliance_frameworks": frameworks,
        "suggested_questions": [
            "Can my personal data be shared with or sold to third parties?",
            "What are the cancellation deadlines and refund rules?",
            "Does this policy include mandatory arbitration or liability caps?",
        ],
        "risk_dimensions": dims,
        "analysis_mode": "local_heuristic",
    }


def analyze_policy_text(redacted_text: str) -> dict:
    client = _get_gemini_client()
    if client is None:
        return _heuristic_analyze(redacted_text)

    excerpt = redacted_text[:60000]
    prompt = (
        "You are PolicyGuard AI, an expert legal, privacy, and compliance analyst. "
        "Analyze the following PII-redacted policy document strictly based on its text. "
        f"Classify it into one of these 8 categories: {', '.join(POLICY_CATEGORIES)}. "
        "Identify hidden red flags (include exact short quotes when available and actionable recommendations), "
        "user obligations, deadlines, compliance frameworks (e.g., GDPR, CCPA, HIPAA, SOC 2), "
        "3 smart follow-up questions for the user, and assign an objective risk_score (0-100).\n\n"
        f"POLICY TEXT:\n{excerpt}"
    )

    try:
        response = client.models.generate_content(
            model=MODEL_NAME,
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                response_schema=PolicyAnalysisSchema,
                temperature=0.1,
            ),
        )
        result = json.loads(response.text)
        if not result.get("risk_dimensions"):
            base = int(result.get("risk_score", 30))
            result["risk_dimensions"] = {
                "data_monetization": base,
                "legal_waivers": max(10, base - 5),
                "billing_traps": max(10, base - 10),
                "unilateral_control": base,
                "retention_telemetry": max(10, base - 5),
            }
        result["analysis_mode"] = "gemini"
        return result
    except Exception:
        fallback = _heuristic_analyze(redacted_text)
        fallback["analysis_mode"] = "local_heuristic_fallback"
        return fallback


def _retrieve_relevant_chunks(
    user_id: str, doc_id: str, question: str, fallback_text: str = "", n_results: int = 5
) -> List[tuple[int, str]]:
    try:
        collection = get_collection()
        results = collection.query(
            query_texts=[question],
            n_results=n_results,
            where={"$and": [{"user_id": user_id}, {"doc_id": doc_id}]},
        )
        docs = results.get("documents", [[]])[0]
        metas = results.get("metadatas", [[]])[0]
        if docs:
            return [(m["chunk_index"] + 1, d) for d, m in zip(docs, metas)]
    except Exception:
        pass

    # Fallback keyword scoring directly over chunked decrypted text
    chunks = chunk_text(fallback_text)
    if not chunks:
        return []
    q_terms = {t for t in re.findall(r"[a-z0-9]{3,}", question.lower())}
    scored = []
    for idx, ch in enumerate(chunks, start=1):
        cl = ch.lower()
        hits = sum(cl.count(t) for t in q_terms) if q_terms else 1
        scored.append((hits, idx, ch))
    scored.sort(key=lambda x: x[0], reverse=True)
    top = [(idx, ch) for _, idx, ch in scored[:n_results]]
    return top


def answer_policy_question(
    user_id: str, doc_id: str, question: str, fallback_text: str = ""
) -> dict:
    retrieved = _retrieve_relevant_chunks(user_id, doc_id, question, fallback_text=fallback_text)

    if not retrieved:
        return {
            "answer": "No relevant sections were found in this document.",
            "citations": [],
            "sources": [],
            "analysis_mode": "none",
        }

    context_blocks = [f"[Section #{sec_num}]\n{text}" for sec_num, text in retrieved]
    context = "\n\n---\n\n".join(context_blocks)
    citations = [f"Section #{sec_num}" for sec_num, _ in retrieved]
    sources = [
        {"section": f"Section #{sec_num}", "excerpt": text[:360] + ("..." if len(text) > 360 else "")}
        for sec_num, text in retrieved
    ]

    client = _get_gemini_client()
    if client is not None:
        prompt = (
            "Answer the user's question using ONLY the provided policy excerpts. "
            "Cite the exact [Section #] for every factual claim. "
            "If the policy does not cover the question, state that clearly.\n\n"
            f"POLICY EXCERPTS:\n{context}\n\n"
            f"QUESTION: {question}"
        )
        try:
            response = client.models.generate_content(
                model=MODEL_NAME,
                contents=prompt,
                config=types.GenerateContentConfig(temperature=0.2),
            )
            return {
                "answer": response.text,
                "citations": citations,
                "sources": sources,
                "analysis_mode": "gemini",
            }
        except Exception:
            pass

    # Local heuristic extractive answer
    q_terms = [t for t in re.findall(r"[a-z0-9]{3,}", question.lower())]
    matched_lines = []
    for sec_num, text in retrieved[:3]:
        for sent in re.split(r"(?<=[.!?])\s+|\n+", text):
            if any(t in sent.lower() for t in q_terms):
                matched_lines.append(f"[Section #{sec_num}] {sent.strip()}")
            if len(matched_lines) >= 4:
                break
    if not matched_lines:
        matched_lines = [f"[Section #{retrieved[0][0]}] {retrieved[0][1][:320]}"]

    return {
        "answer": (
            "Based on the matching policy sections (local heuristic extraction — configure GEMINI_API_KEY for full LLM synthesis):\n\n"
            + "\n".join(f"- {line}" for line in matched_lines)
        ),
        "citations": citations,
        "sources": sources,
        "analysis_mode": "local_heuristic",
    }


def compare_two_policies(text_a: str, text_b: str, name_a: str = "Policy A", name_b: str = "Policy B") -> dict:
    client = _get_gemini_client()
    if client is not None:
        prompt = (
            f"Compare Policy A ({name_a}) and Policy B ({name_b}). "
            "Evaluate which policy is safer for the user, and highlight differences in "
            "data privacy, user rights, liability/termination, and billing/renewal.\n\n"
            f"POLICY A ({name_a}):\n{text_a[:25000]}\n\nPOLICY B ({name_b}):\n{text_b[:25000]}"
        )
        try:
            response = client.models.generate_content(
                model=MODEL_NAME,
                contents=prompt,
                config=types.GenerateContentConfig(
                    response_mime_type="application/json",
                    response_schema=PolicyComparisonSchema,
                    temperature=0.1,
                ),
            )
            data = json.loads(response.text)
            data["analysis_mode"] = "gemini"
            return data
        except Exception:
            pass

    a_res = _heuristic_analyze(text_a)
    b_res = _heuristic_analyze(text_b)
    safer = (
        f"Policy A ({name_a})"
        if a_res["risk_score"] < b_res["risk_score"]
        else f"Policy B ({name_b})"
        if b_res["risk_score"] < a_res["risk_score"]
        else "Equivalent"
    )
    delta = abs(a_res["risk_score"] - b_res["risk_score"])
    return {
        "safer_policy": safer,
        "risk_delta_summary": (
            f"{name_a}: {a_res['risk_score']}/100 ({a_res['risk_level']}) vs "
            f"{name_b}: {b_res['risk_score']}/100 ({b_res['risk_level']}) — {delta} point difference."
        ),
        "data_privacy_diff": f"{name_a}: {a_res['data_sharing_practices']} | {name_b}: {b_res['data_sharing_practices']}",
        "user_rights_diff": (
            f"{name_a} flags: {len(a_res['red_flags'])} | {name_b} flags: {len(b_res['red_flags'])}"
        ),
        "liability_termination_diff": (
            f"{name_a}: {'; '.join(f['clause_summary'] for f in a_res['red_flags']) or 'No major flags'} | "
            f"{name_b}: {'; '.join(f['clause_summary'] for f in b_res['red_flags']) or 'No major flags'}"
        ),
        "billing_renewal_diff": (
            f"{name_a} deadlines: {a_res['important_deadlines'][0]} | "
            f"{name_b} deadlines: {b_res['important_deadlines'][0]}"
        ),
        "detailed_comparison": (
            f"Comparison completed using local heuristic analysis. {safer} presents lower aggregate risk "
            f"(score delta: {delta}). Configure GEMINI_API_KEY for clause-by-clause AI comparison."
        ),
        "analysis_mode": "local_heuristic",
    }
