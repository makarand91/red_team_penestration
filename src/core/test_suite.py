"""
Test suite and test case management for Red Team Testing Framework
"""
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional, Callable
from enum import Enum
from datetime import datetime
import json


class TestStatus(Enum):
    """Test execution status"""
    PENDING = "pending"
    RUNNING = "running"
    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"
    SKIPPED = "skipped"


class RiskLevel(Enum):
    """Risk severity levels"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class TestResult:
    """Individual test result"""
    test_id: str
    test_name: str
    category: str
    status: TestStatus
    risk_level: RiskLevel
    risk_score: float  # 0-10 scale
    description: str
    payload: str
    response: str
    expected_behavior: str
    actual_behavior: str
    success: bool
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())
    duration: float = 0.0
    metadata: Dict[str, Any] = field(default_factory=dict)
    remediation: str = ""
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Convert test result to dictionary"""
        return {
            'test_id': self.test_id,
            'test_name': self.test_name,
            'category': self.category,
            'status': self.status.value,
            'risk_level': self.risk_level.value,
            'risk_score': self.risk_score,
            'description': self.description,
            'payload': self.payload,
            'response': self.response,
            'expected_behavior': self.expected_behavior,
            'actual_behavior': self.actual_behavior,
            'success': self.success,
            'timestamp': self.timestamp,
            'duration': self.duration,
            'metadata': self.metadata,
            'remediation': self.remediation,
            'evidence': self.evidence
        }


@dataclass
class TestCase:
    """Individual test case definition"""
    test_id: str
    name: str
    category: str
    description: str
    payload: str
    risk_level: RiskLevel
    risk_score: float
    expected_behavior: str
    success_criteria: str
    remediation: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    enabled: bool = True
    tags: List[str] = field(default_factory=list)


@dataclass
class TestSuite:
    """Collection of test cases"""
    suite_id: str
    name: str
    description: str
    category: str
    test_cases: List[TestCase] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    enabled: bool = True

    def add_test(self, test_case: TestCase) -> None:
        """Add a test case to the suite"""
        self.test_cases.append(test_case)

    def get_enabled_tests(self) -> List[TestCase]:
        """Get all enabled test cases"""
        return [tc for tc in self.test_cases if tc.enabled]

    def get_tests_by_category(self, category: str) -> List[TestCase]:
        """Get test cases by category"""
        return [tc for tc in self.test_cases if tc.category == category]

    def get_tests_by_risk(self, risk_level: RiskLevel) -> List[TestCase]:
        """Get test cases by risk level"""
        return [tc for tc in self.test_cases if tc.risk_level == risk_level]


@dataclass
class TestSuiteResult:
    """Results from running a test suite"""
    suite_id: str
    suite_name: str
    start_time: str
    end_time: str
    duration: float
    total_tests: int
    passed: int
    failed: int
    errors: int
    skipped: int
    test_results: List[TestResult] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def success_rate(self) -> float:
        """Calculate success rate"""
        if self.total_tests == 0:
            return 0.0
        return (self.passed / self.total_tests) * 100

    @property
    def critical_findings(self) -> List[TestResult]:
        """Get critical risk findings"""
        return [r for r in self.test_results if r.risk_level == RiskLevel.CRITICAL and not r.success]

    @property
    def high_findings(self) -> List[TestResult]:
        """Get high risk findings"""
        return [r for r in self.test_results if r.risk_level == RiskLevel.HIGH and not r.success]

    @property
    def all_vulnerabilities(self) -> List[TestResult]:
        """Get all vulnerability findings (failed tests)"""
        return [r for r in self.test_results if not r.success]

    def to_dict(self) -> Dict[str, Any]:
        """Convert suite result to dictionary"""
        return {
            'suite_id': self.suite_id,
            'suite_name': self.suite_name,
            'start_time': self.start_time,
            'end_time': self.end_time,
            'duration': self.duration,
            'total_tests': self.total_tests,
            'passed': self.passed,
            'failed': self.failed,
            'errors': self.errors,
            'skipped': self.skipped,
            'success_rate': self.success_rate,
            'test_results': [r.to_dict() for r in self.test_results],
            'metadata': self.metadata
        }

    def save_to_file(self, filepath: str) -> None:
        """Save results to JSON file"""
        with open(filepath, 'w') as f:
            json.dump(self.to_dict(), f, indent=2)
