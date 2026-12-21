from types import SimpleNamespace

from app.services.risk_service import RiskService


def make_event(**overrides):
    defaults = {
        "validation_warnings": [],
        "pe_info": None,
        "entropy_info": None,
        "virustotal_info": None,
        "threat_intel_info": None,
    }
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


def test_clean_file_has_zero_risk():
    service = RiskService()

    result = service.get_summary(make_event())

    assert result["score"] == 0
    assert result["verdict"] == "Benign"


def test_validation_warning_increases_risk():
    service = RiskService()
    event = make_event(validation_warnings=["Extension mismatch"])

    result = service.get_summary(event)

    assert result["score"] > 0


def test_suspicious_api_increases_risk():
    service = RiskService()
    event = make_event(
        pe_info={"suspicious_apis": ["VirtualAlloc"]}
    )

    result = service.get_summary(event)

    assert result["score"] > 0


def test_multiple_process_injection_apis_increase_risk():
    service = RiskService()

    single = make_event(
        pe_info={"suspicious_apis": ["VirtualAlloc"]}
    )
    combined = make_event(
        pe_info={
            "suspicious_apis": [
                "VirtualAlloc",
                "WriteProcessMemory",
                "CreateRemoteThread",
            ]
        }
    )

    assert (
        service.calculate_score(combined)
        > service.calculate_score(single)
    )


def test_high_entropy_increases_risk():
    service = RiskService()
    event = make_event(
        entropy_info={"entropy": 7.8}
    )

    result = service.get_summary(event)

    assert result["score"] > 0


def test_packer_detection_increases_risk():
    service = RiskService()
    event = make_event(
        pe_info={
            "suspicious_apis": [],
            "packer": {
                "detected": True,
                "reason_count": 1,
                "reasons": ["Known packer section: UPX"],
            },
        }
    )

    result = service.get_summary(event)

    assert result["score"] > 0


def test_virustotal_detections_increase_risk():
    service = RiskService()
    event = make_event(
        virustotal_info={
            "detections": 10,
            "total_engines": 70,
        }
    )

    result = service.get_summary(event)

    assert result["score"] > 0


def test_risk_score_never_exceeds_100():
    service = RiskService()
    event = make_event(
        validation_warnings=["Warning"] * 10,
        pe_info={
            "suspicious_apis": [
                "VirtualAlloc",
                "WriteProcessMemory",
                "CreateRemoteThread",
            ],
            "packer": {
                "detected": True,
                "reason_count": 10,
                "reasons": ["Packer"] * 10,
            },
        },
        entropy_info={"entropy": 8.0},
        virustotal_info={
            "detections": 70,
            "total_engines": 70,
        },
    )

    assert service.calculate_score(event) <= 100


def test_verdict_thresholds():
    service = RiskService()

    assert service.calculate_verdict(10) == "Benign"
    assert service.calculate_verdict(20) == "Suspicious"
    assert service.calculate_verdict(50) == "Malicious"


def test_yara_high_severity_increases_risk():
    service = RiskService()
    event = make_event(
        yara_info={
            "matches": [
                {
                    "rule": "Malware_Detection",
                    "meta": {"severity": "high"},
                }
            ]
        }
    )

    result = service.get_summary(event)

    assert result["score"] == 20
    assert result["breakdown"][0]["indicator"] == "YARA rule matches"


def test_yara_medium_severity_increases_risk():
    service = RiskService()
    event = make_event(
        yara_info={
            "matches": [
                {
                    "rule": "Suspicious_Behavior",
                    "meta": {"severity": "medium"},
                }
            ]
        }
    )

    assert service.calculate_score(event) == 10


def test_yara_duplicate_rules_count_once():
    service = RiskService()
    event = make_event(
        yara_info={
            "matches": [
                {
                    "rule": "Same_Rule",
                    "meta": {"severity": "high"},
                },
                {
                    "rule": "Same_Rule",
                    "meta": {"severity": "high"},
                },
            ]
        }
    )

    assert service.calculate_score(event) == 20


def test_yara_score_is_capped_at_30():
    service = RiskService()
    event = make_event(
        yara_info={
            "matches": [
                {
                    "rule": f"Rule_{index}",
                    "meta": {"severity": "critical"},
                }
                for index in range(5)
            ]
        }
    )

    assert service.calculate_score(event) == 30


def test_malformed_yara_data_does_not_crash():
    service = RiskService()
    event = make_event(
        yara_info={
            "matches": [
                None,
                {"rule": None, "meta": {}},
                {"rule": "Invalid_Meta", "meta": None},
                {"rule": "Unknown_Severity", "meta": {"severity": "unknown"}},
            ]
        }
    )

    assert service.calculate_score(event) == 0


def test_abuseipdb_verified_match_increases_risk():
    service = RiskService()
    event = make_event(
        threat_intel_info={
            "enabled": True,
            "results": [
                {
                    "provider": "AbuseIPDB",
                    "indicator_type": "ip",
                    "indicator": "8.8.8.8",
                    "abuse_confidence_score": 75,
                }
            ],
        }
    )

    result = service.get_summary(event)

    assert result["score"] == 10
    assert result["breakdown"][0]["indicator"] == (
        "Verified threat intelligence matches"
    )


def test_low_abuseipdb_confidence_does_not_increase_risk():
    service = RiskService()
    event = make_event(
        threat_intel_info={
            "enabled": True,
            "results": [
                {
                    "provider": "AbuseIPDB",
                    "indicator_type": "ip",
                    "indicator": "8.8.8.8",
                    "abuse_confidence_score": 20,
                }
            ],
        }
    )

    assert service.calculate_score(event) == 0


def test_urlhaus_confirmed_match_increases_risk():
    service = RiskService()
    event = make_event(
        threat_intel_info={
            "enabled": True,
            "results": [
                {
                    "provider": "URLhaus",
                    "indicator_type": "url",
                    "indicator": "https://example.com/malware",
                    "query_status": "ok",
                }
            ],
        }
    )

    assert service.calculate_score(event) == 10


def test_threat_intel_score_is_capped_at_20():
    service = RiskService()
    event = make_event(
        threat_intel_info={
            "enabled": True,
            "results": [
                {
                    "provider": "AbuseIPDB",
                    "indicator_type": "ip",
                    "indicator": f"8.8.8.{index}",
                    "abuse_confidence_score": 90,
                }
                for index in range(5)
            ],
        }
    )

    result = service.get_summary(event)

    assert result["score"] == 20
    assert result["breakdown"][0]["points"] == 20


def test_duplicate_abuseipdb_indicator_counts_once():
    service = RiskService()
    result = service.get_summary(make_event(
        threat_intel_info={
            "results": [
                {
                    "provider": "AbuseIPDB",
                    "indicator_type": "ip",
                    "indicator": "8.8.8.8",
                    "abuse_confidence_score": 90,
                },
                {
                    "provider": "AbuseIPDB",
                    "indicator_type": "ip",
                    "indicator": "8.8.8.8",
                    "abuse_confidence_score": 90,
                },
            ]
        }
    ))

    assert result["score"] == 10


def test_invalid_abuseipdb_confidence_does_not_increase_risk():
    service = RiskService()
    result = service.get_summary(make_event(
        threat_intel_info={
            "results": [
                {
                    "provider": "AbuseIPDB",
                    "indicator_type": "ip",
                    "indicator": "8.8.8.8",
                    "abuse_confidence_score": 150,
                }
            ]
        }
    ))

    assert result["score"] == 0


def test_boolean_virustotal_detections_do_not_increase_risk():
    service = RiskService()
    result = service.get_summary(make_event(
        virustotal_info={
            "detections": True,
            "total_engines": 70,
        }
    ))

    assert result["score"] == 0


def test_duplicate_urlhaus_domain_counts_once():
    service = RiskService()
    result = service.get_summary(make_event(
        threat_intel_info={
            "results": [
                {
                    "provider": "URLhaus",
                    "indicator_type": "domain",
                    "indicator": "malware.example",
                    "query_status": "ok",
                    "url_count": 5,
                },
                {
                    "provider": "URLhaus",
                    "indicator_type": "domain",
                    "indicator": "malware.example",
                    "query_status": "ok",
                    "url_count": 5,
                },
            ]
        }
    ))

    assert result["score"] == 10


def test_malformed_pe_data_does_not_crash():
    service = RiskService()
    result = service.get_summary(make_event(
        pe_info="invalid PE data"
    ))

    assert result["score"] == 0
    assert result["verdict"] == "Benign"


def test_malformed_pe_section_does_not_crash():
    service = RiskService()
    result = service.get_summary(make_event(
        pe_info={
            "suspicious_apis": [],
            "sections": ["invalid section"],
        }
    ))

    assert result["score"] == 0


def test_malformed_entropy_data_does_not_crash():
    service = RiskService()
    result = service.get_summary(make_event(
        entropy_info="invalid entropy data"
    ))

    assert result["score"] == 0


def test_malformed_yara_data_does_not_crash():
    service = RiskService()
    result = service.get_summary(make_event(
        yara_info="invalid YARA data"
    ))

    assert result["score"] == 0


def test_malformed_threat_intel_data_does_not_crash():
    service = RiskService()
    result = service.get_summary(make_event(
        threat_intel_info="invalid threat intelligence"
    ))

    assert result["score"] == 0


def test_malformed_virustotal_data_does_not_crash():
    service = RiskService()
    result = service.get_summary(make_event(
        virustotal_info="invalid VirusTotal data"
    ))

    assert result["score"] == 0


def test_malformed_suspicious_api_entries_are_ignored():
    service = RiskService()
    result = service.get_summary(make_event(
        pe_info={
            "suspicious_apis": [
                "VirtualAlloc",
                None,
                {"invalid": "entry"},
            ]
        }
    ))

    assert result["score"] == 5


def test_boolean_entropy_does_not_increase_risk():
    service = RiskService()
    result = service.get_summary(make_event(
        entropy_info={"entropy": True}
    ))

    assert result["score"] == 0


def test_malformed_threat_intel_provider_is_ignored():
    service = RiskService()
    result = service.get_summary(make_event(
        threat_intel_info={
            "results": [
                {
                    "provider": {"invalid": "provider"},
                    "indicator_type": "ip",
                    "indicator": "8.8.8.8",
                    "abuse_confidence_score": 90,
                }
            ]
        }
    ))

    assert result["score"] == 0
