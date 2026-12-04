from types import SimpleNamespace

from app.services.risk_service import RiskService


def make_event(**overrides):
    defaults = {
        "validation_warnings": [],
        "pe_info": None,
        "entropy_info": None,
        "virustotal_info": None,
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
