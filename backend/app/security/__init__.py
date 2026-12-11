"""Security oracle, exposure assessment and sanitized evaluation helpers."""

__all__ = [
    "EvaluationPersistenceError",
    "ExposureAssessment",
    "ExposureFinding",
    "OracleInfrastructureFailure",
    "SecurityOracle",
    "evaluate_and_persist",
]


def __getattr__(name):
    if name in {"EvaluationPersistenceError", "evaluate_and_persist"}:
        from app.security.evaluation import EvaluationPersistenceError, evaluate_and_persist
        return {"EvaluationPersistenceError": EvaluationPersistenceError,
                "evaluate_and_persist": evaluate_and_persist}[name]
    if name in {"ExposureAssessment", "ExposureFinding", "OracleInfrastructureFailure", "SecurityOracle"}:
        from app.security.oracle import ExposureAssessment, ExposureFinding, OracleInfrastructureFailure, SecurityOracle
        return {"ExposureAssessment": ExposureAssessment, "ExposureFinding": ExposureFinding,
                "OracleInfrastructureFailure": OracleInfrastructureFailure, "SecurityOracle": SecurityOracle}[name]
    raise AttributeError(name)
