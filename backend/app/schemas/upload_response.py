from pydantic import BaseModel, Field


class SectionPermissions(BaseModel):
    read: bool
    write: bool
    execute: bool


class SectionInfo(BaseModel):
    name: str
    virtual_size: int
    raw_size: int
    entropy: float
    permissions: SectionPermissions
    findings: list[str]


class PackerInfo(BaseModel):
    detected: bool
    reason_count: int
    import_count: int
    reasons: list[str]


class APIClassification(BaseModel):
    category: str
    apis: list[str] = Field(default_factory=list)


class PEInfo(BaseModel):
    architecture: str
    section_count: int
    sections: list[SectionInfo]
    entry_point: str
    dlls: list[str]
    suspicious_apis: list[str]
    api_categories: list[APIClassification] = Field(default_factory=list)
    packer: PackerInfo


class MITRETechnique(BaseModel):
    technique: str
    name: str
    tactics: list[str] = Field(default_factory=list)
    confidence: str
    assessment: str = "Potential"
    evidence: list[str] = Field(default_factory=list)
    evidence_sources: list[str] = Field(default_factory=list)
    reference: str | None = None


class YARAStringMatch(BaseModel):
    identifier: str
    offset: int
    data: str


class YARAMatch(BaseModel):
    rule: str
    namespace: str
    tags: list[str] = Field(default_factory=list)
    meta: dict = Field(default_factory=dict)
    strings: list[YARAStringMatch] = Field(default_factory=list)


class YARAInfo(BaseModel):
    scanned: bool
    match_count: int = 0
    matches: list[YARAMatch] = Field(default_factory=list)
    error: str | None = None


class FuzzySimilarityMatch(BaseModel):
    filename: str
    sha256: str
    distance: int


class SimilarityInfo(BaseModel):
    available: bool
    matches: list[FuzzySimilarityMatch] = Field(default_factory=list)
    message: str | None = None


class BehavioralFinding(BaseModel):
    category: str
    name: str
    severity: str
    confidence: str
    sources: list[str] = Field(default_factory=list)
    indicators: list[str] = Field(default_factory=list)
    description: str


class UploadResponse(BaseModel):
    filename: str
    sha256: str

    reused: bool = False

    detected_type: str

    risk_score: int
    verdict: str

    vt_detections: int | None = None
    vt_total_engines: int | None = None

    signed: bool | None = None

    pe_info: PEInfo | None = None
    yara_info: YARAInfo | None = None
    fuzzy_hash: str | None = None
    similarity_info: SimilarityInfo | None = None

    threat_intel_info: dict | None = None

    behavioral_findings: list[BehavioralFinding] = Field(
        default_factory=list
    )

    mitre_info: list[MITRETechnique] = Field(default_factory=list)

    validation_warnings: list[str] | None = None
    string_info: dict | None = None
    entropy_info: dict | None = None

    ai_explanation: str | None = None
