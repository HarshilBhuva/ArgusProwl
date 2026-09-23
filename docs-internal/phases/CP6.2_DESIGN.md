# CP6.2 Design: Approved ATT&CK Mapping Registry

## Executive Summary

This document outlines the minimal design for implementing the **Approved ATT&CK Mapping Registry** as specified in TODO 1-11. The registry provides deterministic, auditable mapping from detection rules to ATT&CK techniques while maintaining strict security boundaries and architectural constraints.

## Core Design Principles

### 1. Single Source of Truth
```
Version-controlled ArgusProwl mapping registry
        ↓
approved rule-level mappings
        ↓
validated against ATT&CK knowledge
```

- **config/attck_mappings.yaml** is the ONLY authoritative source
- YAML `metadata.mitre_attack` is dead data (not parsed)
- YAML `technique` field in RuleDefinition is candidate metadata only

### 2. Security Boundary
```
Detection
    ↓
Decision
    ↓
Alert
    ↓
ATT&CK mapping/enrichment
```

- No modifications to `DecisionEngine`
- No modifications to detector decision logic
- ATT&CK mappings do NOT affect detection confidence/severity/priority
- ATT&CK mappings do NOT affect deduplication, fingerprinting, lifecycle
- ATT&CK mappings do NOT create incidents or add suppression/whitelisting

### 3. Knowledge Service Integration
- Uses existing `AttckKnowledgeService` for technique existence validation
- No duplication of ATT&CK knowledge database
- No remote ATT&CK imports
- No modification of CP6.1 snapshot behavior

## Proposed Implementation

### 1. Mapping Model (`app/attck/models.py`)

```python
@dataclass(frozen=True, slots=True)
class AttckMapping:
    """Immutable ATT&CK mapping from rule to technique.
    
    Attributes:
        rule_id: Detection rule identifier (e.g., "port_scan").
        technique_id: ATT&CK technique ID (e.g., "T1046").
        subtechnique_id: Optional sub-technique ID.
        mapping_type: One of DIRECT/SUPPORTED/CONTEXTUAL/NONE.
        attck_version: ATT&CK version this mapping was validated against.
    """
    rule_id: str
    technique_id: str
    subtechnique_id: str | None = None
    mapping_type: str = "DIRECT"  # DIRECT, SUPPORTED, CONTEXTUAL, NONE
    attck_version: str = ""
```

### 2. Mapping Registry (`app/attck/mapping_registry.py`)

```python
class AttckMappingRegistry:
    """Deterministic registry of approved ATT&CK mappings.
    
    Responsibilities:
    - Load mappings from config/attck_mappings.yaml
    - Validate each mapping against AttckKnowledgeService
    - Provide read-only lookup APIs
    - Enforce security bounds and validation rules
    """
    
    def __init__(self, knowledge_service: AttckKnowledgeService):
        self._knowledge_service = knowledge_service
        self._mappings: dict[str, list[AttckMapping]] = {}  # rule_id -> mappings
        self._attck_version = ""
    
    def load_from_config(self, config_path: str | Path) -> None:
        """Load and validate mappings from YAML config file.
        
        Raises:
            ValidationError: On any validation failure (malformed YAML, 
                           unknown technique, invalid mapping type, etc.)
        """
        # Load YAML
        # Validate schema
        # For each mapping:
        #   - Validate rule_id format
        #   - Validate technique_id exists in knowledge service
        #   - Validate mapping_type is one of allowed values
        #   - Check for duplicates
        #   - Store mappings
    
    def get_for_rule(self, rule_id: str) -> list[AttckMapping]:
        """Get all mappings for a specific rule ID.
        
        Returns:
            List of mappings (empty if rule has no mappings).
            Deterministic ordering by technique_id.
        """
        return self._mappings.get(rule_id, [])
    
    def get_all(self) -> list[AttckMapping]:
        """Get all mappings across all rules.
        
        Returns:
            Flattened list of all mappings.
            Deterministic ordering by rule_id then technique_id.
        """
        result = []
        for rule_mappings in self._mappings.values():
            result.extend(rule_mappings)
        return sorted(result, key=lambda m: (m.rule_id, m.technique_id))
    
    def validate(self) -> list[str]:
        """Validate registry integrity.
        
        Returns:
            List of validation error messages (empty if valid).
        """
        errors = []
        # Check for duplicate (rule_id, technique_id, mapping_type)
        # Check for unknown techniques
        # Check for invalid mapping types
        return errors
```

### 3. Configuration (`config/attck_mappings.yaml`)

```yaml
# Approved ATT&CK mappings from CP3.1
# This is the SINGLE authoritative source for ATT&CK mappings
# YAML rule metadata (metadata.mitre_attack) is NOT authoritative

mappings:
  # Rule: port_scan
  - rule_id: "port_scan"
    technique_id: "T1046"
    mapping_type: "DIRECT"
    attck_version: "14.0"
  
  - rule_id: "port_scan"
    technique_id: "T1046"
    mapping_type: "SUPPORTED"
    attck_version: "14.0"
  
  - rule_id: "port_scan"
    technique_id: "T1046"
    mapping_type: "CONTEXTUAL"
    attck_version: "14.0"
  
  # Rule: vertical_scan
  - rule_id: "vertical_scan"
    technique_id: "T1046"
    mapping_type: "DIRECT"
    attck_version: "14.0"
  
  # Rule: horizontal_scan
  - rule_id: "horizontal_scan"
    technique_id: "T1046"
    mapping_type: "DIRECT"
    attck_version: "14.0"
  
  # Rule: syn_scan
  - rule_id: "syn_scan"
    technique_id: "T1046"
    mapping_type: "SUPPORTED"
    attck_version: "14.0"
  
  - rule_id: "syn_scan"
    technique_id: "T1498"
    mapping_type: "SUPPORTED"
    attck_version: "14.0"
  
  # Rule: connection_flood
  - rule_id: "connection_flood"
    technique_id: "T1498"
    mapping_type: "DIRECT"
    attck_version: "14.0"
  
  # Rule: failed_connections
  - rule_id: "failed_connections"
    technique_id: "T1110"
    mapping_type: "SUPPORTED"
    attck_version: "14.0"
  
  # Rule: long_connection
  - rule_id: "long_connection"
    technique_id: "T1041"
    mapping_type: "SUPPORTED"
    attck_version: "14.0"
  
  - rule_id: "long_connection"
    technique_id: "T1071"
    mapping_type: "SUPPORTED"
    attck_version: "14.0"
  
  # Rule: event_count_correlation
  - rule_id: "event_count_correlation"
    technique_id: "T1110"
    mapping_type: "SUPPORTED"
    attck_version: "14.0"
```

### 4. DI Registration (`app/core/application.py`)

```python
# Phase 6.2: Register ATT&CK mapping registry (optional, disabled by default)
attck_cfg = self._config.attck
if attck_cfg.enabled:
    from app.attck.mapping_registry import AttckMappingRegistry
    from app.attck.knowledge_service import AttckKnowledgeService
    
    # Get knowledge service (already registered by Phase 6.1)
    knowledge_service = self._container.resolve(AttckKnowledgeService)
    
    self._container.register_singleton(
        AttckMappingRegistry,
        lambda: AttckMappingRegistry(knowledge_service),
    )
    
    # Load mappings from config
    registry = self._container.resolve(AttckMappingRegistry)
    registry.load_from_config(attck_cfg.mapping_registry_path)
```

### 5. Configuration Extension (`app/models/configuration.py`)

```python
@dataclass(slots=True)
class AttckConfig:
    """ATT&CK knowledge layer configuration.

    Attributes:
        enabled: Whether the ATT&CK knowledge service is active.
            When False, core detection continues normally and all
            ATT&CK lookups return None.
        snapshot_path: Path to the current ATT&CK snapshot file.
        previous_snapshot_path: Path to the previous known-good snapshot.
            If empty, derived automatically from snapshot_path.
        mapping_registry_path: Path to the approved ATT&CK mappings config.
    """

    enabled: bool = False
    snapshot_path: str = "data/attck_snapshot.json"
    previous_snapshot_path: str = ""
    mapping_registry_path: str = "config/attck_mappings.yaml"
```

### 6. Validation (`app/attck/mapping_validator.py`)

```python
class AttckMappingValidator:
    """Validates ATT&CK mappings against security and business rules.
    
    Validation rules:
    1. Rule IDs must be valid (exist in RuleLoader.DETECTORS or hardcoded)
    2. Technique IDs must exist in AttckKnowledgeService
    3. Mapping types must be one of: DIRECT, SUPPORTED, CONTEXTUAL, NONE
    4. No duplicate (rule_id, technique_id, mapping_type) entries
    5. YAML schema must be valid
    6. Input size limits must be enforced
    7. No unsafe YAML constructs allowed
    8. Fail closed on invalid mappings
    """
    
    def __init__(self, knowledge_service: AttckKnowledgeService):
        self._knowledge_service = knowledge_service
    
    def validate_mapping(self, mapping: dict) -> list[str]:
        """Validate a single mapping entry.
        
        Returns:
            List of error messages (empty if valid).
        """
        errors = []
        
        # 1. Validate rule_id
        if not self._validate_rule_id(mapping.get("rule_id", "")):
            errors.append(f"Invalid rule_id: {mapping.get('rule_id')}")
        
        # 2. Validate technique_id
        technique_id = mapping.get("technique_id", "")
        if not self._validate_technique_id(technique_id):
            errors.append(f"Unknown technique_id: {technique_id}")
        
        # 3. Validate mapping_type
        mapping_type = mapping.get("mapping_type", "")
        if mapping_type not in ("DIRECT", "SUPPORTED", "CONTEXTUAL", "NONE"):
            errors.append(f"Invalid mapping_type: {mapping_type}")
        
        # 4. Validate subtechnique_id if present
        if "subtechnique_id" in mapping and mapping["subtechnique_id"]:
            if not self._validate_subtechnique_id(mapping["subtechnique_id"]):
                errors.append(f"Unknown subtechnique_id: {mapping['subtechnique_id']}")
        
        return errors
    
    def _validate_rule_id(self, rule_id: str) -> bool:
        """Check if rule_id exists in the system."""
        # Check RuleLoader.DETECTORS
        # Check hardcoded rule IDs
        # Check if rule exists in rules/ directory
        pass
    
    def _validate_technique_id(self, technique_id: str) -> bool:
        """Check if technique exists in ATT&CK knowledge."""
        return self._knowledge_service.get_technique(technique_id) is not None
    
    def _validate_subtechnique_id(self, subtechnique_id: str) -> bool:
        """Check if subtechnique exists in ATT&CK knowledge."""
        # Sub-techniques have format like T1071.001
        # Check if technique exists and is a sub-technique
        technique = self._knowledge_service.get_technique(subtechnique_id)
        return technique is not None and technique.parent_technique_id is not None
```

## API Design

### Minimal APIs (`app/attck/mapping_registry.py`)

```python
class AttckMappingRegistry:
    # Read-only lookup APIs
    def get_for_rule(self, rule_id: str) -> list[AttckMapping]:
        """Get all mappings for a specific rule ID."""
    
    def get_all(self) -> list[AttckMapping]:
        """Get all mappings across all rules."""
    
    def validate(self) -> list[str]:
        """Validate registry integrity."""
    
    # Properties for introspection
    @property
    def is_enabled(self) -> bool:
        """Whether the registry is loaded and active."""
    
    @property
    def attck_version(self) -> str:
        """ATT&CK version of loaded mappings."""
    
    @property
    def rule_count(self) -> int:
        """Number of rules with mappings."""
    
    @property
    def mapping_count(self) -> int:
        """Total number of mappings."""
```

## Security Requirements

### 1. Input Validation
- Validate rule IDs against known detectors
- Validate technique IDs against ATT&CK knowledge service
- Reject unknown techniques/sub-techniques
- Validate mapping types against allowed values
- Reject duplicate entries

### 2. YAML Security
- Use `yaml.safe_load()` (already used by RuleLoader)
- Enforce size limits on input
- Reject unsafe YAML constructs
- Fail closed on invalid mappings

### 3. Memory Bounds
- Bounded results from lookup APIs
- No unbounded data structures
- Deterministic ordering

### 4. Dependency Direction
- Detection → Decision → Alert → ATT&CK mapping
- No modifications to DecisionEngine
- No modifications to detector logic

## Testing Strategy

### Focused Tests
1. **Valid authoritative mapping loads**
2. **All approved CP3.1 mappings**
3. **DIRECT/SUPPORTED/CONTEXTUAL/NONE semantics**
4. **Unknown technique rejection**
5. **Unknown sub-technique rejection**
6. **Duplicate mapping rejection**
7. **Malformed mapping file rejection**
8. **Invalid mapping type rejection**
9. **Unsafe YAML construct rejection**
10. **Deterministic lookup ordering**
11. **Bounded results**
12. **ATT&CK disabled behavior**
13. **Knowledge-service unavailable behavior**
14. **Rule metadata does NOT become authoritative**
15. **Rejected CP3.1 mappings remain absent**

### Test Files
- `tests/test_attck_mapping_registry.py` - Core registry tests
- `tests/test_attck_mappings_config.py` - Config file tests
- `tests/test_attck_mapping_validation.py` - Validation tests

## Verification Checklist

### Pre-Completion Verification
- [ ] `compileall` passes
- [ ] Focused CP6.2 tests pass
- [ ] Full test suite passes
- [ ] Config validation passes
- [ ] Health/startup check passes
- [ ] `git diff --check` passes

### Report Requirements
1. Exact focused test count
2. Exact full-suite count
3. Exact changed files
4. Dependencies added
5. Authoritative mapping source (`config/attck_mappings.yaml`)
6. Complete mapping table actually implemented
7. Validation rules implemented
8. ATT&CK knowledge-service integration
9. Disabled behavior preserved
10. Security boundary verification
11. Any remaining limitations

## Hard Stop

**Do not implement CP6.3** - Return research/design findings and CP6.2 implementation result for architectural review.

## Next Steps

1. Implement mapping model in `app/attck/models.py`
2. Implement registry in `app/attck/mapping_registry.py`
3. Create config file `config/attck_mappings.yaml`
4. Update configuration model in `app/models/configuration.py`
5. Update DI registration in `app/core/application.py`
6. Implement validation in `app/attck/mapping_validator.py`
7. Write focused tests
8. Run verification checklist