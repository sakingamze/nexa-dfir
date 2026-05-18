from app.rules import apply_detection_rules
import os
import re
import json
import shutil
import hashlib
import hmac
from datetime import datetime, timedelta

import jwt
import pandas as pd

from fastapi import FastAPI, Depends, UploadFile, File, HTTPException, Header
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib import colors

from .database import engine, SessionLocal, Base
from .models import (
    Case,
    User,
    Artifact,
    AnalysisResult,
    IOC,
    ThreatIntelCache,
    AuditLog,
)


app = FastAPI(title="NEXA DFIR API", version="0.5.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

Base.metadata.create_all(bind=engine)

UPLOAD_DIR = "uploads"
REPORT_DIR = "reports"

SECRET_KEY = "nexa-dfir-secret-key"
ALGORITHM = "HS256"


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def hash_password(password: str):
    return hashlib.sha256(password.encode()).hexdigest()


def verify_password(password: str, password_hash: str):
    return hmac.compare_digest(hash_password(password), password_hash)


def create_token(username: str, role: str):
    payload = {
        "sub": username,
        "role": role,
        "exp": datetime.utcnow() + timedelta(hours=8),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def get_current_user(
    authorization: str = Header(None),
    db: Session = Depends(get_db),
):
    if not authorization:
        raise HTTPException(status_code=401, detail="Token yok")

    try:
        token = authorization.replace("Bearer ", "")
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
    except Exception:
        raise HTTPException(status_code=401, detail="Geçersiz token")

    user = db.query(User).filter(User.username == username).first()

    if not user:
        raise HTTPException(status_code=401, detail="Kullanıcı bulunamadı")

    return user


def require_role(allowed_roles):
    def checker(user: User = Depends(get_current_user)):
        if user.role not in allowed_roles:
            raise HTTPException(status_code=403, detail="Bu işlem için yetkin yok")
        return user

    return checker


def write_audit(db: Session, username: str, action: str, target: str):
    log = AuditLog(username=username, action=action, target=target)
    db.add(log)
    db.commit()


def risk_level(score):
    if score >= 120:
        return "high"
    elif score >= 60:
        return "medium"
    else:
        return "low"


def calculate_risk(row):
    score = 0

    if row["extension"] in ["exe", "ps1", "bat"]:
        score += 50

    if "temp" in str(row["path"]).lower() or "appdata" in str(row["path"]).lower():
        score += 30

    if row["size"] > 200000:
        score += 20

    suspicious_keywords = [
        "temp",
        "appdata",
        "roaming",
        "public",
        "invoice",
        "hidden",
        "update",
        "powershell",
        "script",
    ]

    text = (str(row["filename"]) + " " + str(row["path"])).lower()

    for keyword in suspicious_keywords:
        if keyword in text:
            score += 10

    return score


def map_mitre(row):
    techniques = []

    if row["extension"] == "ps1":
        techniques.append("T1059 - Command Execution")

    if "temp" in str(row["path"]).lower() or "appdata" in str(row["path"]).lower():
        techniques.append("T1070 - Defense Evasion")

    if row["extension"] in ["exe", "bat"]:
        techniques.append("T1204 - User Execution")

    return techniques


def check_ioc(row):
    iocs = []

    filename = str(row["filename"]).lower()
    path = str(row["path"]).lower()

    if "temp.exe" in filename:
        iocs.append("Known suspicious filename")

    if row["extension"] in ["exe", "ps1"] and "appdata" in path:
        iocs.append("Suspicious execution location")

    if "invoice" in filename and row["extension"] == "exe":
        iocs.append("Social engineering filename pattern")

    return iocs


def fake_hash_reputation(row):
    if row["extension"] in ["exe", "ps1", "bat"]:
        return "suspicious"
    return "clean"


def load_telemetry():
    telemetry_path = "../sample_data/telemetry.json"

    if not os.path.exists(telemetry_path):
        telemetry_path = "sample_data/telemetry.json"

    if os.path.exists(telemetry_path):
        with open(telemetry_path, "r", encoding="utf-8") as f:
            return json.load(f)

    return []


def load_threat_blacklist():
    blacklist_path = "../sample_data/threat_blacklist.json"

    if not os.path.exists(blacklist_path):
        blacklist_path = "sample_data/threat_blacklist.json"

    if os.path.exists(blacklist_path):
        with open(blacklist_path, "r", encoding="utf-8") as f:
            return json.load(f)

    return {
        "ips": [],
        "domains": [],
        "hashes": [],
    }


def extract_iocs_from_text(text):
    text = str(text)

    ip_pattern = r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"
    domain_pattern = r"\b[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"
    md5_pattern = r"\b[a-fA-F0-9]{32}\b"
    sha256_pattern = r"\b[a-fA-F0-9]{64}\b"

    ips = re.findall(ip_pattern, text)
    domains = re.findall(domain_pattern, text)
    hashes = re.findall(md5_pattern, text) + re.findall(sha256_pattern, text)

    return {
        "ips": ips,
        "domains": domains,
        "hashes": hashes,
    }


def check_threat_intel(iocs):
    blacklist = load_threat_blacklist()
    matches = []

    for ip in iocs["ips"]:
        if ip in blacklist["ips"]:
            matches.append({"type": "ip", "value": ip, "reputation": "malicious"})

    for domain in iocs["domains"]:
        if domain in blacklist["domains"]:
            matches.append({"type": "domain", "value": domain, "reputation": "malicious"})

    for file_hash in iocs["hashes"]:
        if file_hash in blacklist["hashes"]:
            matches.append({"type": "hash", "value": file_hash, "reputation": "malicious"})

    return matches


def enrich_analysis(df):
    df["risk_score"] = df.apply(calculate_risk, axis=1)

    df["anomaly"] = df["risk_score"].apply(
        lambda score: -1 if score >= 100 else 1
    )

    df["anomaly_label"] = df["anomaly"].apply(
        lambda x: "anomaly" if x == -1 else "normal"
    )

    df["final_risk_score"] = df.apply(
        lambda row: row["risk_score"] + 20
        if row["anomaly_label"] == "anomaly"
        else row["risk_score"],
        axis=1,
    )

    telemetry_data = load_telemetry()

    def telemetry_score(row):
        score = 0
        filename = str(row["filename"]).lower()
        path = str(row["path"]).lower()

        for event in telemetry_data:
            event_command = str(event.get("command", "")).lower()
            event_path = str(event.get("path", "")).lower()
            event_process = str(event.get("process", "")).lower()
            event_type = str(event.get("event", "")).lower()

            if filename in event_command or path == event_path:
                if event_type == "process_start":
                    score += 30

                if "powershell" in event_process:
                    score += 30

                if event_type == "network_connection":
                    score += 40

        return score

    df["telemetry_score"] = df.apply(telemetry_score, axis=1)
    df["final_risk_score"] = df["final_risk_score"] + df["telemetry_score"]

    # Detection Rules Engine
    df["rule_result"] = df.apply(
        lambda row: apply_detection_rules(row.to_dict()),
        axis=1
    )

    df["matched_rules"] = df["rule_result"].apply(
        lambda result: result["matched_rules"]
    )

    df["rule_score"] = df["rule_result"].apply(
        lambda result: result["rule_score"]
    )

    df["final_risk_score"] = df["final_risk_score"] + df["rule_score"]

    df["mitre"] = df.apply(
        lambda row: list(
            set(map_mitre(row) + row["rule_result"]["mitre_hits"])
        ),
        axis=1
    )

    df["ioc_flags"] = df.apply(
        lambda row: list(
            set(check_ioc(row) + row["rule_result"]["ioc_hits"])
        ),
        axis=1
    )

    df["hash_reputation"] = df.apply(fake_hash_reputation, axis=1)
    df["risk_level"] = df["final_risk_score"].apply(risk_level)

    return df, telemetry_data


def build_timeline(telemetry_data):
    timeline = []

    for event in telemetry_data:
        timeline.append(
            {
                "time": event.get("timestamp"),
                "event": event.get("event"),
                "process": event.get("process"),
                "target": event.get("command"),
            }
        )

    return sorted(timeline, key=lambda x: x.get("time") or "")



ATTACK_CHAIN_STAGES = [
    {
        "order": 1,
        "stage": "Initial Access / User Execution",
        "mitre": "T1204 - User Execution",
        "signals": ["invoice", "attachment", "download", "public", "downloads", "user execution"],
    },
    {
        "order": 2,
        "stage": "Execution",
        "mitre": "T1059 - Command Execution",
        "signals": ["powershell", "cmd", "ps1", "bat", "script", "encodedcommand", "process_start"],
    },
    {
        "order": 3,
        "stage": "Persistence",
        "mitre": "T1053 - Scheduled Task/Job",
        "signals": ["schtasks", "scheduled", "startup", "runkey", "task scheduler", "persistence"],
    },
    {
        "order": 4,
        "stage": "Defense Evasion",
        "mitre": "T1070 - Defense Evasion",
        "signals": ["hidden", "bypass", "clear", "delete", "remove", "wevtutil", "appdata", "temp"],
    },
    {
        "order": 5,
        "stage": "Credential Access",
        "mitre": "T1003 - OS Credential Dumping",
        "signals": ["mimikatz", "credential", "lsass", "dump", "password", "hashdump"],
    },
    {
        "order": 6,
        "stage": "Command & Control / Tool Transfer",
        "mitre": "T1105 - Ingress Tool Transfer",
        "signals": ["certutil", "bitsadmin", "curl", "wget", "http", "https", "network_connection"],
    },
]


def safe_json_loads(value, default):
    if value is None:
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except Exception:
        return default


def normalize_event_text(item):
    if item is None:
        return ""

    if isinstance(item, dict):
        parts = []
        for value in item.values():
            if isinstance(value, (list, dict)):
                parts.append(json.dumps(value, ensure_ascii=False))
            else:
                parts.append(str(value))
        return " ".join(parts).lower()

    return str(item).lower()


def detect_attack_chain(top_files=None, timeline=None):
    top_files = top_files or []
    timeline = timeline or []

    combined_events = []
    combined_events.extend(top_files)
    combined_events.extend(timeline)

    full_text = " ".join(normalize_event_text(item) for item in combined_events)
    detected_stages = []

    for stage in ATTACK_CHAIN_STAGES:
        matched_signals = []

        if stage["mitre"].lower() in full_text:
            matched_signals.append(stage["mitre"])

        for signal in stage["signals"]:
            if signal.lower() in full_text:
                matched_signals.append(signal)

        if matched_signals:
            detected_stages.append(
                {
                    "order": stage["order"],
                    "stage": stage["stage"],
                    "mitre": stage["mitre"],
                    "matched_signals": sorted(list(set(matched_signals))),
                }
            )

    detected_stages = sorted(detected_stages, key=lambda item: item["order"])
    stage_count = len(detected_stages)

    if stage_count >= 5:
        severity = "critical"
        confidence = "high"
    elif stage_count >= 4:
        severity = "high"
        confidence = "high"
    elif stage_count == 3:
        severity = "high"
        confidence = "medium"
    elif stage_count == 2:
        severity = "medium"
        confidence = "medium"
    elif stage_count == 1:
        severity = "low"
        confidence = "low"
    else:
        severity = "none"
        confidence = "none"

    return {
        "attack_chain_detected": stage_count >= 2,
        "severity": severity,
        "confidence": confidence,
        "stage_count": stage_count,
        "stages": detected_stages,
        "explanation": generate_attack_chain_explanation(detected_stages, severity),
    }


def generate_attack_chain_explanation(stages, severity):
    if not stages:
        return "Belirgin bir saldırı zinciri tespit edilmedi. Bulgular tekil dosya veya düşük bağlamlı olay seviyesinde görünüyor."

    stage_names = [stage["stage"] for stage in stages]

    return (
        f"Bu vakada {len(stages)} aşamalı olası saldırı zinciri tespit edildi. "
        f"Görülen aşamalar: {', '.join(stage_names)}. "
        f"Genel saldırı zinciri seviyesi: {severity}."
    )


def generate_case_narrative(top_files, timeline, attack_chain):
    top_files = top_files or []
    timeline = timeline or []

    if not top_files and not timeline:
        return "Bu vaka için henüz anlatı oluşturacak yeterli analiz verisi yok."

    highest_file = top_files[0] if top_files else {}
    filename = highest_file.get("filename", "bilinmeyen dosya")
    risk = highest_file.get("final_risk_score", "N/A")
    level = highest_file.get("risk_level", "unknown")
    mitre = highest_file.get("mitre", [])
    iocs = highest_file.get("ioc_flags", [])

    if attack_chain.get("attack_chain_detected"):
        return (
            f"Bu vakada en dikkat çeken bulgu {filename} dosyasıdır. "
            f"Dosyanın risk skoru {risk} ve seviyesi {level}. "
            f"MITRE eşleşmeleri {', '.join(mitre) if mitre else 'sınırlı'} olarak görünüyor. "
            f"IOC sinyalleri {', '.join(iocs) if iocs else 'belirgin değil'}. "
            f"Timeline ve dosya bulguları birlikte değerlendirildiğinde {attack_chain.get('stage_count')} aşamalı bir saldırı zinciri ihtimali vardır. "
            f"Bu nedenle vaka yalnızca dosya bazlı değil, davranışsal olarak da incelenmelidir."
        )

    return (
        f"Bu vakada en yüksek riskli bulgu {filename} dosyasıdır. "
        f"Risk skoru {risk}, seviyesi {level}. "
        f"Şu an çok aşamalı net bir saldırı zinciri görünmüyor ancak dosya konumu, çalıştırma izi, MITRE eşleşmeleri ve IOC sinyalleri manuel doğrulanmalıdır."
    )


def generate_analyst_recommendations(attack_chain, top_files):
    recommendations = []

    if attack_chain.get("severity") in ["critical", "high"]:
        recommendations.append("İlgili host izole edilmeli ve kullanıcı oturumu incelenmeli.")
        recommendations.append("PowerShell, scheduled task, AppData/Temp ve network bağlantı kayıtları kontrol edilmeli.")
        recommendations.append("Şüpheli dosyaların hash değerleri çıkarılıp threat intelligence kaynaklarında doğrulanmalı.")
    elif attack_chain.get("severity") == "medium":
        recommendations.append("Olay zinciri manuel olarak doğrulanmalı ve timeline üzerinden süreç sırası kontrol edilmeli.")
        recommendations.append("Şüpheli dosyaların çalıştırılma zamanı ve kullanıcı aksiyonu incelenmeli.")
    else:
        recommendations.append("Kritik saldırı zinciri görünmüyor; yüksek riskli tekil bulgular manuel incelenmeli.")

    if top_files:
        recommendations.append("Top risky files listesindeki ilk 5 dosya öncelikli analiz edilmeli.")

    return recommendations


def build_analysis_intelligence(analysis):
    top_files = safe_json_loads(analysis.top_files, [])
    timeline = safe_json_loads(analysis.timeline, [])
    attack_chain = detect_attack_chain(top_files, timeline)
    narrative = generate_case_narrative(top_files, timeline, attack_chain)
    recommendations = generate_analyst_recommendations(attack_chain, top_files)

    return {
        "attack_chain": attack_chain,
        "case_narrative": narrative,
        "analyst_recommendations": recommendations,
    }

def get_latest_analysis(db: Session, case_id: int):
    return (
        db.query(AnalysisResult)
        .filter(AnalysisResult.case_id == case_id)
        .order_by(AnalysisResult.id.desc())
        .first()
    )


def save_iocs(db: Session, case_id: int, df):
    for _, row in df.iterrows():
        text = f"{row.get('filename', '')} {row.get('path', '')}"
        extracted_iocs = extract_iocs_from_text(text)
        threat_matches = check_threat_intel(extracted_iocs)

        for ip in extracted_iocs["ips"]:
            db.add(IOC(case_id=case_id, type="ip", value=ip, risk_level="unknown"))

        for domain in extracted_iocs["domains"]:
            db.add(IOC(case_id=case_id, type="domain", value=domain, risk_level="unknown"))

        for file_hash in extracted_iocs["hashes"]:
            db.add(IOC(case_id=case_id, type="hash", value=file_hash, risk_level="unknown"))

        for match in threat_matches:
            db.add(
                IOC(
                    case_id=case_id,
                    type=match["type"],
                    value=match["value"],
                    risk_level=match["reputation"],
                )
            )

            db.add(
                ThreatIntelCache(
                    value=match["value"],
                    source="local_blacklist",
                    reputation=match["reputation"],
                    raw_response=json.dumps(match),
                )
            )

        for flag in row["ioc_flags"]:
            db.add(
                IOC(
                    case_id=case_id,
                    type="file",
                    value=str(row["filename"]),
                    risk_level=str(row["risk_level"]),
                )
            )

    db.commit()


@app.get("/")
def home():
    return {"message": "NEXA DFIR çalışıyor"}


@app.post("/auth/register")
def register(
    username: str,
    password: str,
    role: str = "viewer",
    db: Session = Depends(get_db),
):
    if role not in ["admin", "analyst", "viewer"]:
        raise HTTPException(status_code=400, detail="Geçersiz rol")

    existing_user = db.query(User).filter(User.username == username).first()

    if existing_user:
        raise HTTPException(status_code=400, detail="Bu kullanıcı zaten var")

    new_user = User(
        username=username,
        password_hash=hash_password(password),
        role=role,
    )

    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    write_audit(db, username, "REGISTER", f"role={role}")

    return {
        "message": "Kullanıcı oluşturuldu",
        "username": new_user.username,
        "role": new_user.role,
    }


@app.post("/auth/login")
def login(
    username: str,
    password: str,
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.username == username).first()

    if not user or not verify_password(password, user.password_hash):
        raise HTTPException(status_code=401, detail="Hatalı kullanıcı adı veya şifre")

    token = create_token(user.username, user.role)

    write_audit(db, user.username, "LOGIN", "system")

    return {
        "access_token": token,
        "token_type": "bearer",
        "role": user.role,
    }


@app.get("/auth/me")
def me(user: User = Depends(get_current_user)):
    return {
        "username": user.username,
        "role": user.role,
    }


@app.post("/cases")
def create_case(
    name: str,
    description: str,
    db: Session = Depends(get_db),
    user: User = Depends(require_role(["admin", "analyst"])),
):
    new_case = Case(
        name=name,
        description=description,
        created_by=user.username,
    )

    db.add(new_case)
    db.commit()
    db.refresh(new_case)

    write_audit(db, user.username, "CREATE_CASE", f"case_id={new_case.id}")

    return new_case


@app.get("/cases")
def list_cases(
    db: Session = Depends(get_db),
    user: User = Depends(require_role(["admin", "analyst", "viewer"])),
):
    write_audit(db, user.username, "LIST_CASES", "cases")
    return db.query(Case).order_by(Case.id.desc()).all()


@app.get("/cases/{case_id}")
def get_case(
    case_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_role(["admin", "analyst", "viewer"])),
):
    case = db.query(Case).filter(Case.id == case_id).first()

    if not case:
        raise HTTPException(status_code=404, detail="Case bulunamadı")

    return case


@app.post("/cases/{case_id}/upload")
def upload_artifact(
    case_id: int,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: User = Depends(require_role(["admin", "analyst"])),
):
    case = db.query(Case).filter(Case.id == case_id).first()

    if not case:
        raise HTTPException(status_code=404, detail="Case bulunamadı")

    os.makedirs(UPLOAD_DIR, exist_ok=True)

    case_upload_dir = os.path.join(UPLOAD_DIR, f"case_{case_id}")
    os.makedirs(case_upload_dir, exist_ok=True)

    file_path = os.path.join(case_upload_dir, file.filename)

    with open(file_path, "wb") as buffer:
        shutil.copyfileobj(file.file, buffer)

    artifact = Artifact(
        case_id=case_id,
        filename=file.filename,
        file_path=file_path,
        file_type=file.filename.split(".")[-1].lower(),
        uploaded_by=user.username,
    )

    db.add(artifact)
    db.commit()
    db.refresh(artifact)

    df = pd.read_csv(file_path)
    df, telemetry_data = enrich_analysis(df)

    timeline = build_timeline(telemetry_data)
    # Dashboard consistency fix:
    # Store the full analyzed dataset sorted by risk. The frontend should calculate
    # dashboard metrics from all analyzed rows, not only the top 5 rows.
    top_risks = df.sort_values(by="final_risk_score", ascending=False)

    attack_chain = detect_attack_chain(top_risks.head(5).to_dict(orient="records"), timeline)
    case_narrative = generate_case_narrative(
        top_risks.head(5).to_dict(orient="records"),
        timeline,
        attack_chain,
    )
    analyst_recommendations = generate_analyst_recommendations(
        attack_chain,
        top_risks.head(5).to_dict(orient="records"),
    )

    summary = "Normal davranış gözlemlendi."
    high_risk = df[df["final_risk_score"] > 80]

    if attack_chain.get("attack_chain_detected"):
        summary = "Çok aşamalı olası saldırı zinciri tespit edildi."
    elif len(high_risk) > 0:
        summary = "Yüksek riskli ve şüpheli aktiviteler tespit edildi."

    risk_counts = df["risk_level"].value_counts().to_dict()
    risk_distribution = {
        "high": int(risk_counts.get("high", 0)),
        "medium": int(risk_counts.get("medium", 0)),
        "low": int(risk_counts.get("low", 0)),
    }

    analysis = AnalysisResult(
        case_id=case_id,
        artifact_id=artifact.id,
        total_files=len(df),
        risk_distribution=json.dumps(risk_distribution, ensure_ascii=False),
        top_files=json.dumps(top_risks.to_dict(orient="records"), ensure_ascii=False),
        timeline=json.dumps(timeline, ensure_ascii=False),
        summary=summary,
    )

    db.add(analysis)
    db.commit()
    db.refresh(analysis)

    save_iocs(db, case_id, df)

    write_audit(
        db,
        user.username,
        "UPLOAD_AND_ANALYZE_ARTIFACT",
        f"case_id={case_id}, artifact_id={artifact.id}, analysis_id={analysis.id}",
    )

    return {
        "case_id": case_id,
        "artifact_id": artifact.id,
        "analysis_id": analysis.id,
        "uploaded_by": user.username,
        "total_files": len(df),
        "risk_distribution": risk_distribution,
        "top_risky_files": top_risks.head(5).to_dict(orient="records"),
        "all_files": top_risks.to_dict(orient="records"),
        "timeline": timeline,
        "attack_chain": attack_chain,
        "case_narrative": case_narrative,
        "analyst_recommendations": analyst_recommendations,
        "summary": summary,
    }


@app.get("/cases/{case_id}/artifacts")
def list_artifacts(
    case_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_role(["admin", "analyst", "viewer"])),
):
    write_audit(db, user.username, "LIST_ARTIFACTS", f"case_id={case_id}")

    return (
        db.query(Artifact)
        .filter(Artifact.case_id == case_id)
        .order_by(Artifact.id.desc())
        .all()
    )


@app.get("/cases/{case_id}/analyses")
def list_analyses(
    case_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_role(["admin", "analyst", "viewer"])),
):
    analyses = (
        db.query(AnalysisResult)
        .filter(AnalysisResult.case_id == case_id)
        .order_by(AnalysisResult.id.desc())
        .all()
    )

    write_audit(db, user.username, "LIST_ANALYSES", f"case_id={case_id}")

    return analyses


@app.get("/cases/{case_id}/dashboard")
def get_dashboard(
    case_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_role(["admin", "analyst", "viewer"])),
):
    analysis = get_latest_analysis(db, case_id)

    if not analysis:
        return {
            "case_id": case_id,
            "message": "Bu case için analiz yok",
            "risk_distribution": {},
            "top_files": [],
            "timeline": [],
            "attack_chain": {},
            "case_narrative": "Henüz analiz yok",
            "analyst_recommendations": [],
            "summary": "Henüz analiz yok",
        }

    intelligence = build_analysis_intelligence(analysis)

    write_audit(db, user.username, "VIEW_DASHBOARD", f"case_id={case_id}")

    return {
        "case_id": case_id,
        "analysis_id": analysis.id,
        "viewed_by": user.username,
        "risk_distribution": safe_json_loads(analysis.risk_distribution, {}),
        "top_files": safe_json_loads(analysis.top_files, []),
        "all_files": safe_json_loads(analysis.top_files, []),
        "timeline": safe_json_loads(analysis.timeline, []),
        "attack_chain": intelligence["attack_chain"],
        "case_narrative": intelligence["case_narrative"],
        "analyst_recommendations": intelligence["analyst_recommendations"],
        "summary": analysis.summary,
    }



@app.get("/cases/{case_id}/attack-chain")
def get_attack_chain(
    case_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_role(["admin", "analyst", "viewer"])),
):
    analysis = get_latest_analysis(db, case_id)

    if not analysis:
        return {
            "case_id": case_id,
            "message": "Bu case için analiz yok",
            "attack_chain": {},
        }

    intelligence = build_analysis_intelligence(analysis)

    write_audit(db, user.username, "VIEW_ATTACK_CHAIN", f"case_id={case_id}")

    return {
        "case_id": case_id,
        "analysis_id": analysis.id,
        "attack_chain": intelligence["attack_chain"],
        "case_narrative": intelligence["case_narrative"],
        "analyst_recommendations": intelligence["analyst_recommendations"],
    }


@app.get("/cases/{case_id}/narrative")
def get_case_narrative(
    case_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_role(["admin", "analyst", "viewer"])),
):
    analysis = get_latest_analysis(db, case_id)

    if not analysis:
        return {
            "case_id": case_id,
            "message": "Bu case için analiz yok",
            "case_narrative": "Henüz analiz yok",
        }

    intelligence = build_analysis_intelligence(analysis)

    write_audit(db, user.username, "VIEW_CASE_NARRATIVE", f"case_id={case_id}")

    return {
        "case_id": case_id,
        "analysis_id": analysis.id,
        "case_narrative": intelligence["case_narrative"],
        "analyst_recommendations": intelligence["analyst_recommendations"],
    }

@app.get("/cases/{case_id}/iocs")
def list_iocs(
    case_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_role(["admin", "analyst", "viewer"])),
):
    write_audit(db, user.username, "LIST_IOCS", f"case_id={case_id}")

    return (
        db.query(IOC)
        .filter(IOC.case_id == case_id)
        .order_by(IOC.id.desc())
        .all()
    )


@app.get("/threat-intel/cache")
def list_threat_cache(
    db: Session = Depends(get_db),
    user: User = Depends(require_role(["admin", "analyst"])),
):
    return db.query(ThreatIntelCache).order_by(ThreatIntelCache.id.desc()).all()


@app.get("/cases/{case_id}/report")
def generate_report(
    case_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_role(["admin", "analyst", "viewer"])),
):
    os.makedirs(REPORT_DIR, exist_ok=True)

    analysis = get_latest_analysis(db, case_id)

    if not analysis:
        return {"message": "Rapor için analiz yok"}

    risk_distribution = safe_json_loads(analysis.risk_distribution, {})
    top_files = safe_json_loads(analysis.top_files, [])
    timeline = safe_json_loads(analysis.timeline, [])
    intelligence = build_analysis_intelligence(analysis)
    attack_chain = intelligence["attack_chain"]
    case_narrative = intelligence["case_narrative"]
    analyst_recommendations = intelligence["analyst_recommendations"]

    report_path = os.path.join(REPORT_DIR, f"nexa_dfir_case_{case_id}_report.pdf")

    doc = SimpleDocTemplate(report_path)
    styles = getSampleStyleSheet()
    elements = []

    header = Table(
        [["NEXA DFIR", "Digital Forensics & Incident Response Report"]],
        colWidths=[160, 340],
    )
    header.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, 0), colors.HexColor("#15161c")),
                ("BACKGROUND", (1, 0), (1, 0), colors.HexColor("#2a2238")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.white),
                ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (0, 0), 18),
                ("FONTSIZE", (1, 0), (1, 0), 11),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("PADDING", (0, 0), (-1, -1), 12),
            ]
        )
    )

    elements.append(header)
    elements.append(Spacer(1, 20))

    elements.append(Paragraph("Vaka Özeti", styles["Heading1"]))
    elements.append(Paragraph(f"Case ID: {case_id}", styles["Normal"]))
    elements.append(Paragraph(f"Generated By: {user.username}", styles["Normal"]))
    elements.append(Paragraph(f"Analysis ID: {analysis.id}", styles["Normal"]))
    elements.append(Paragraph(f"Total Files: {analysis.total_files}", styles["Normal"]))
    elements.append(Paragraph(f"Summary: {analysis.summary}", styles["Normal"]))
    elements.append(Paragraph(f"Case Narrative: {case_narrative}", styles["Normal"]))
    elements.append(Paragraph("Analyst Recommendations: " + " | ".join(analyst_recommendations), styles["Normal"]))
    elements.append(Spacer(1, 20))

    high_count = risk_distribution.get("high", 0)
    medium_count = risk_distribution.get("medium", 0)
    low_count = risk_distribution.get("low", 0)

    risk_table = Table(
        [
            ["Risk Level", "Count"],
            ["HIGH", high_count],
            ["MEDIUM", medium_count],
            ["LOW", low_count],
        ],
        colWidths=[250, 250],
    )

    risk_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#15161c")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#6d5dfb")),
                ("BACKGROUND", (0, 2), (-1, 2), colors.HexColor("#a78bfa")),
                ("BACKGROUND", (0, 3), (-1, 3), colors.HexColor("#c4b5fd")),
                ("TEXTCOLOR", (0, 1), (-1, 3), colors.black),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("PADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )

    elements.append(risk_table)
    elements.append(Spacer(1, 25))

    elements.append(Paragraph("En Kritik Dosyalar", styles["Heading1"]))

    critical_rows = [["Filename", "Risk", "Level", "Reputation", "Rule Score"]]

    for row in top_files:
        critical_rows.append(
            [
                str(row.get("filename")),
                str(row.get("final_risk_score")),
                str(row.get("risk_level")),
                str(row.get("hash_reputation")),
                str(row.get("rule_score", 0)),
            ]
        )

    critical_table = Table(critical_rows, colWidths=[150, 70, 80, 110, 90])
    critical_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2a2238")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )

    elements.append(critical_table)
    elements.append(Spacer(1, 25))

    elements.append(Paragraph("Detection Rules", styles["Heading1"]))

    rule_rows = [["Filename", "Matched Rules"]]

    for row in top_files:
        matched_rules = row.get("matched_rules", [])
        rule_rows.append(
            [
                str(row.get("filename")),
                ", ".join(matched_rules) if matched_rules else "None",
            ]
        )

    rule_table = Table(rule_rows, colWidths=[180, 320])
    rule_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#4c1d95")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )

    elements.append(rule_table)
    elements.append(Spacer(1, 25))

    elements.append(Paragraph("MITRE ATT&CK Eşleşmeleri", styles["Heading1"]))

    mitre_rows = [["Filename", "MITRE Techniques"]]

    for row in top_files:
        mitre_rows.append(
            [
                str(row.get("filename")),
                ", ".join(row.get("mitre", [])) if row.get("mitre") else "None",
            ]
        )

    mitre_table = Table(mitre_rows, colWidths=[180, 320])
    mitre_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#312e81")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )

    elements.append(mitre_table)
    elements.append(Spacer(1, 25))

    elements.append(Paragraph("Attack Chain Detection", styles["Heading1"]))

    attack_rows = [["Stage", "MITRE", "Matched Signals"]]

    for stage in attack_chain.get("stages", []):
        attack_rows.append(
            [
                str(stage.get("stage")),
                str(stage.get("mitre")),
                ", ".join(stage.get("matched_signals", [])),
            ]
        )

    if len(attack_rows) == 1:
        attack_rows.append(["No chain", "None", "No multi-stage attack chain detected"])

    attack_table = Table(attack_rows, colWidths=[170, 150, 180])
    attack_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#7f1d1d")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )

    elements.append(Paragraph(f"Severity: {attack_chain.get('severity')}", styles["Normal"]))
    elements.append(Paragraph(f"Confidence: {attack_chain.get('confidence')}", styles["Normal"]))
    elements.append(Paragraph(attack_chain.get("explanation", ""), styles["Normal"]))
    elements.append(Spacer(1, 10))
    elements.append(attack_table)
    elements.append(Spacer(1, 25))

    elements.append(Paragraph("Timeline", styles["Heading1"]))

    timeline_rows = [["Time", "Process", "Event", "Target"]]

    for event in timeline:
        timeline_rows.append(
            [
                str(event.get("time")),
                str(event.get("process")),
                str(event.get("event")),
                str(event.get("target")),
            ]
        )

    timeline_table = Table(timeline_rows, colWidths=[130, 120, 130, 120])
    timeline_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#15161c")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )

    elements.append(timeline_table)

    doc.build(elements)

    write_audit(db, user.username, "GENERATE_REPORT", f"case_id={case_id}")

    return FileResponse(
        path=report_path,
        filename=f"nexa_dfir_case_{case_id}_report.pdf",
        media_type="application/pdf",
    )


@app.get("/audit-logs")
def list_audit_logs(
    db: Session = Depends(get_db),
    user: User = Depends(require_role(["admin"])),
):
    return db.query(AuditLog).order_by(AuditLog.id.desc()).all()