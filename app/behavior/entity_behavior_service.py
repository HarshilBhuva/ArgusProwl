"""Entity behavior service implementation.

Owns and manages entity behavior profiles with bounded state.
Thread-safe profile storage and lookup.
"""

from __future__ import annotations

from collections import OrderedDict
from datetime import UTC, datetime, timedelta
from threading import Lock
from typing import Iterator

from hashlib import sha256
from typing import TYPE_CHECKING, Iterator

if TYPE_CHECKING:
    from app.metrics.collector import MetricsCollector

from app.behavior.bounded_value_set import BoundedValueSet
from app.behavior.entity_behavior_profile import EntityBehaviorProfile, ProfileMaturity
from app.behavior.entity_behavior_summary import EntityBehaviorSummary


class EntityBehaviorService:
    """Owns entity behavior profile state.

    Manages bounded profiles for entity+dimension combinations with LRU eviction.
    Profiles store the set of observed dimension values per entity, enabling
    first-seen detection.

    Thread-safe for concurrent access.

    TTL Semantics:
        TTL is defined as a FRESHNESS concept, not a retention guarantee.
        Profiles are NOT automatically expired and removed after TTL.
        Instead:
        - TTL defines when a profile is considered STALE (not current)
        - Stale profiles still participate in detection
        - Stale profiles are evicted via LRU when the service is at capacity
        - New observations on stale profiles transition them back to active

    This model is chosen because:
        1. First-seen detection is stateless per event — stale profiles still work
        2. Removing profiles could cause repeated first-seen alerts for legitimate activity
        3. Memory is bounded via max_profiles LRU eviction
        4. Simpler, deterministic behavior

    Attributes:
        max_profiles: Maximum number of profiles to store.
        max_values_per_profile: Maximum distinct values per profile.
        max_value_length: Maximum length of value strings.
        stale_timeout: Duration after which a profile is considered stale.
    """

    def __init__(
        self,
        max_profiles: int = 100000,
        max_values_per_profile: int = 1000,
        max_value_length: int = 256,
        stale_timeout: timedelta = timedelta(hours=24),
        rare_threshold: int = 3,
        rare_min_observations: int = 5,
        metrics_collector: MetricsCollector | None = None,
    ) -> None:
        """Initialize entity behavior service.

        Args:
            max_profiles: Maximum number of profiles to store.
            max_values_per_profile: Maximum distinct values per profile.
            max_value_length: Maximum length of value strings.
            stale_timeout: Duration after which a profile is considered stale.
            rare_threshold: Threshold for rare value detection.
            rare_min_observations: Minimum observations for rare detection.
            metrics_collector: Optional MetricsCollector for telemetry.
        """
        if max_profiles <= 0:
            raise ValueError(f"max_profiles must be positive, got {max_profiles}")
        if max_values_per_profile <= 0:
            raise ValueError(f"max_values_per_profile must be positive, got {max_values_per_profile}")
        if max_value_length <= 0:
            raise ValueError(f"max_value_length must be positive, got {max_value_length}")
        if rare_threshold <= 0:
            raise ValueError(f"rare_threshold must be positive, got {rare_threshold}")
        if rare_min_observations <= 0:
            raise ValueError(f"rare_min_observations must be positive, got {rare_min_observations}")

        self._max_profiles = max_profiles
        self._max_values_per_profile = max_values_per_profile
        self._max_value_length = max_value_length
        self._stale_timeout = stale_timeout
        self._rare_threshold = rare_threshold
        self._rare_min_observations = rare_min_observations
        self._metrics_collector = metrics_collector

        # Register counters
        self._summary_queries_counter = self._register_counter("entity_behavior_summary_queries_total")
        self._summary_generated_counter = self._register_counter("entity_behavior_summary_generated_total")
        self._summary_missing_counter = self._register_counter("entity_behavior_summary_missing_total")

        # Profile storage: profile_key -> EntityBehaviorProfile
        self._profiles: OrderedDict[str, EntityBehaviorProfile] = OrderedDict()

        # Value storage per profile: profile_key -> BoundedValueSet
        self._value_sets: OrderedDict[str, BoundedValueSet] = OrderedDict()

        # Value counts per profile: profile_key -> {value: count}
        self._value_counts: dict[str, dict[str, int]] = {}

        self._lock = Lock()

    def _register_counter(self, name: str) -> Any:
        """Register or retrieve a counter metric."""
        if self._metrics_collector is None:
            from app.metrics.metrics import Counter
            return Counter(name)
        try:
            return self._metrics_collector.get_counter(name)
        except KeyError:
            return self._metrics_collector.register_counter(name)

    @property
    def max_profiles(self) -> int:
        """Return the maximum number of profiles."""
        return self._max_profiles

    @property
    def profile_count(self) -> int:
        """Return the current number of profiles."""
        with self._lock:
            return len(self._profiles)

    @property
    def max_values_per_profile(self) -> int:
        """Return the maximum values per profile."""
        return self._max_values_per_profile

    @property
    def max_value_length(self) -> int:
        """Return the maximum value length."""
        return self._max_value_length

    @property
    def stale_timeout(self) -> timedelta:
        """Return the stale timeout duration."""
        return self._stale_timeout

    def _build_profile_key(self, entity_type: str, entity_id: str, dimension: str) -> str:
        """Build a profile key from entity and dimension.

        Args:
            entity_type: Type of entity.
            entity_id: Unique identifier of entity.
            dimension: Behavioral dimension field.

        Returns:
            Profile key string.
        """
        return f"{entity_type}:{entity_id}|dimension:{dimension}"

    def get_profile(
        self,
        entity_type: str,
        entity_id: str,
        dimension: str,
    ) -> EntityBehaviorProfile | None:
        """Get a profile by entity and dimension.

        Args:
            entity_type: Type of entity.
            entity_id: Unique identifier of entity.
            dimension: Behavioral dimension field.

        Returns:
            The profile if it exists, None otherwise.
        """
        profile_key = self._build_profile_key(entity_type, entity_id, dimension)
        with self._lock:
            profile = self._profiles.get(profile_key)
            if profile is not None:
                self._profiles.move_to_end(profile_key)
            return profile

    def get_or_create_profile(
        self,
        entity_type: str,
        entity_id: str,
        dimension: str,
        timestamp: datetime,
    ) -> EntityBehaviorProfile:
        """Get an existing profile or create a new one.

        If the profile exists, it is moved to the end (most recently used).
        If the profile does not exist, a new one is created.

        Args:
            entity_type: Type of entity.
            entity_id: Unique identifier of entity.
            dimension: Behavioral dimension field.
            timestamp: UTC timestamp for the observation.

        Returns:
            The existing or newly created profile.
        """
        profile_key = self._build_profile_key(entity_type, entity_id, dimension)

        with self._lock:
            # Check if profile exists
            if profile_key in self._profiles:
                profile = self._profiles[profile_key]
                self._profiles.move_to_end(profile_key)
                return profile

            # Create new profile with LRU eviction if at capacity
            if len(self._profiles) >= self._max_profiles:
                evicted_key = self._profiles.popitem(last=False)
                self._value_sets.pop(evicted_key[0], None)
                self._value_counts.pop(evicted_key[0], None)

            profile = EntityBehaviorProfile.create(
                entity_type=entity_type,
                entity_id=entity_id,
                dimension=dimension,
                timestamp=timestamp,
            )
            self._profiles[profile_key] = profile
            self._value_sets[profile_key] = BoundedValueSet(
                max_values=self._max_values_per_profile,
                max_value_length=self._max_value_length,
            )
            return profile

    def get_summary(
        self,
        entity_type: str,
        entity_id: str,
        dimension: str,
        max_top_values: int = 10,
    ) -> EntityBehaviorSummary | None:
        """Get a descriptive summary of an entity's behavior.

        Args:
            entity_type: Type of entity.
            entity_id: Unique identifier of entity.
            dimension: Behavioral dimension field.
            max_top_values: Maximum number of top values to include.

        Returns:
            The summary if the profile exists, None otherwise.
        """
        if self._summary_queries_counter is not None:
            self._summary_queries_counter.increment()

        profile_key = self._build_profile_key(entity_type, entity_id, dimension)

        with self._lock:
            profile = self._profiles.get(profile_key)
            if profile is None:
                if self._summary_missing_counter is not None:
                    self._summary_missing_counter.increment()
                return None

            value_counts = self._value_counts.get(profile_key, {})

            # Convert keys to hash representation if they are oversized
            def get_key(value: str) -> str:
                if len(value) > self._max_value_length:
                    return sha256(value.encode("utf-8")).hexdigest()
                return value

            # Aggregate counts by key (to handle collisions if any, though unlikely)
            aggregated_counts: dict[str, int] = {}
            for value, count in value_counts.items():
                key = get_key(value)
                aggregated_counts[key] = aggregated_counts.get(key, 0) + count

            # Sort top values: count (desc), then value (asc)
            sorted_values = sorted(
                aggregated_counts.items(),
                key=lambda item: (-item[1], item[0])
            )

            top_values = sorted_values[:max_top_values]

            summary = EntityBehaviorSummary(
                entity_type=profile.entity_type,
                entity_id=profile.entity_id,
                dimension=profile.dimension,
                observation_count=profile.observation_count,
                distinct_value_count=profile.distinct_value_count,
                first_seen=profile.first_seen,
                last_seen=profile.last_seen,
                maturity=profile.maturity,
                top_values=top_values,
            )

            if self._summary_generated_counter is not None:
                self._summary_generated_counter.increment()

            return summary

    def record_observation(
        self,
        entity_type: str,
        entity_id: str,
        dimension: str,
        dimension_value: str,
        timestamp: datetime,
    ) -> tuple[EntityBehaviorProfile, bool]:
        """Record an observation and check if it's a first-seen value.

        Args:
            entity_type: Type of entity.
            entity_id: Unique identifier of entity.
            dimension: Behavioral dimension field.
            dimension_value: The observed dimension value.
            timestamp: UTC timestamp of the observation.

        Returns:
            Tuple of (updated_profile, is_first_seen) where is_first_seen
            indicates whether this was a new distinct value for the profile.
        """
        profile_key = self._build_profile_key(entity_type, entity_id, dimension)

        with self._lock:
            # Get or create profile
            if profile_key not in self._profiles:
                if len(self._profiles) >= self._max_profiles:
                    evicted_key = self._profiles.popitem(last=False)
                    self._value_sets.pop(evicted_key[0], None)
                    self._value_counts.pop(evicted_key[0], None)

                profile = EntityBehaviorProfile.create(
                    entity_type=entity_type,
                    entity_id=entity_id,
                    dimension=dimension,
                    timestamp=timestamp,
                )
                self._profiles[profile_key] = profile
                self._value_sets[profile_key] = BoundedValueSet(
                    max_values=self._max_values_per_profile,
                    max_value_length=self._max_value_length,
                )
                # New profile: value_set.add() hasn't been called yet, do it now
                value_set = self._value_sets[profile_key]
                is_new, _ = value_set.add(dimension_value)
                # Initialize and increment value count
                if profile_key not in self._value_counts:
                    self._value_counts[profile_key] = {}
                self._value_counts[profile_key][dimension_value] = (
                    self._value_counts[profile_key].get(dimension_value, 0) + 1
                )
                return profile, is_new

            # Existing profile
            profile = self._profiles[profile_key]
            self._profiles.move_to_end(profile_key)

            # Record value observation
            value_set = self._value_sets[profile_key]
            is_new, _ = value_set.add(dimension_value)

            # Update value count atomically
            if profile_key not in self._value_counts:
                self._value_counts[profile_key] = {}
            self._value_counts[profile_key][dimension_value] = (
                self._value_counts[profile_key].get(dimension_value, 0) + 1
            )

            # Update profile with observation
            updated_profile = profile.with_observation(timestamp, is_new)

            # Check maturity based on stale timeout
            maturity = updated_profile.maturity
            if updated_profile.last_seen is not None:
                age = datetime.now(UTC) - updated_profile.last_seen
                if age > self._stale_timeout:
                    maturity = ProfileMaturity.STALE

            if maturity != updated_profile.maturity:
                updated_profile = updated_profile.with_maturity(maturity)

            self._profiles[profile_key] = updated_profile
            return updated_profile, is_new

    def get_value_count(
        self,
        entity_type: str,
        entity_id: str,
        dimension: str,
        dimension_value: str,
    ) -> int:
        """Get the count for a specific value in a profile.

        Args:
            entity_type: Type of entity.
            entity_id: Unique identifier of entity.
            dimension: Behavioral dimension field.
            dimension_value: The value to get the count for.

        Returns:
            The count of the value, or 0 if not found.
        """
        profile_key = self._build_profile_key(entity_type, entity_id, dimension)

        with self._lock:
            if profile_key not in self._value_counts:
                return 0
            return self._value_counts[profile_key].get(dimension_value, 0)

    def clear_value_counts(self, profile_key: str) -> None:
        """Clear all value counts for a profile.

        Args:
            profile_key: The profile key to clear counts for.
        """
        with self._lock:
            if profile_key in self._value_counts:
                self._value_counts[profile_key].clear()

    def has_value(
        self,
        entity_type: str,
        entity_id: str,
        dimension: str,
        dimension_value: str,
    ) -> bool:
        """Check if a value has been observed for an entity+dimension.

        This method only checks without modifying state.

        Args:
            entity_type: Type of entity.
            entity_id: Unique identifier of entity.
            dimension: Behavioral dimension field.
            dimension_value: The value to check.

        Returns:
            True if the value has been observed, False otherwise.
        """
        profile_key = self._build_profile_key(entity_type, entity_id, dimension)

        with self._lock:
            value_set = self._value_sets.get(profile_key)
            if value_set is None:
                return False
            return dimension_value in value_set

    def check_and_record_first_seen(
        self,
        entity_type: str,
        entity_id: str,
        dimension: str,
        dimension_value: str,
        timestamp: datetime,
    ) -> tuple[EntityBehaviorProfile | None, bool]:
        """Check if value is first-seen and record it atomically.

        This method combines the check-and-record operation atomically. It checks
        if the value has been seen, and if not, records it and returns first-seen=True.
        This is the preferred method for first-seen detection.

        Args:
            entity_type: Type of entity.
            entity_id: Unique identifier of entity.
            dimension: Behavioral dimension field.
            dimension_value: The observed dimension value.
            timestamp: UTC timestamp of the observation.

        Returns:
            Tuple of (profile, is_first_seen) where is_first_seen indicates
            whether this was a new distinct value. Profile is None if entity/dimension
            values are missing.
        """
        profile_key = self._build_profile_key(entity_type, entity_id, dimension)

        with self._lock:
            # Get or create profile if needed
            if profile_key not in self._profiles:
                if len(self._profiles) >= self._max_profiles:
                    evicted_key = self._profiles.popitem(last=False)
                    self._value_sets.pop(evicted_key[0], None)
                    self._value_counts.pop(evicted_key[0], None)

                profile = EntityBehaviorProfile.create(
                    entity_type=entity_type,
                    entity_id=entity_id,
                    dimension=dimension,
                    timestamp=timestamp,
                )
                self._profiles[profile_key] = profile
                self._value_sets[profile_key] = BoundedValueSet(
                    max_values=self._max_values_per_profile,
                    max_value_length=self._max_value_length,
                )
            else:
                profile = self._profiles[profile_key]
                self._profiles.move_to_end(profile_key)

            # Check and record value atomically
            value_set = self._value_sets[profile_key]
            is_new, _ = value_set.add(dimension_value)

            # Update value count atomically
            if profile_key not in self._value_counts:
                self._value_counts[profile_key] = {}
            self._value_counts[profile_key][dimension_value] = (
                self._value_counts[profile_key].get(dimension_value, 0) + 1
            )

            # Update profile with observation
            updated_profile = profile.with_observation(timestamp, is_new)

            # Check maturity based on stale timeout
            maturity = updated_profile.maturity
            if updated_profile.last_seen is not None:
                age = datetime.now(UTC) - updated_profile.last_seen
                if age > self._stale_timeout:
                    maturity = ProfileMaturity.STALE

            if maturity != updated_profile.maturity:
                updated_profile = updated_profile.with_maturity(maturity)

            self._profiles[profile_key] = updated_profile
            return updated_profile, is_new

    def get_profile_maturity(
        self,
        entity_type: str,
        entity_id: str,
        dimension: str,
    ) -> ProfileMaturity:
        """Get the maturity of a profile.

        Args:
            entity_type: Type of entity.
            entity_id: Unique identifier of entity.
            dimension: Behavioral dimension field.

        Returns:
            The profile's maturity state.
        """
        profile_key = self._build_profile_key(entity_type, entity_id, dimension)

        with self._lock:
            profile = self._profiles.get(profile_key)
            if profile is None:
                return ProfileMaturity.EMPTY

            # Check stale timeout
            if profile.last_seen is not None:
                age = datetime.now(UTC) - profile.last_seen
                if age > self._stale_timeout:
                    return ProfileMaturity.STALE

            return profile.maturity

    def get_all_profiles(self) -> list[EntityBehaviorProfile]:
        """Get all profiles (for testing/debugging).

        Returns:
            List of all profiles.
        """
        with self._lock:
            return list(self._profiles.values())

    def get_profile_values(
        self,
        entity_type: str,
        entity_id: str,
        dimension: str,
    ) -> list[str]:
        """Get all observed values for an entity+dimension.

        Args:
            entity_type: Type of entity.
            entity_id: Unique identifier of entity.
            dimension: Behavioral dimension field.

        Returns:
            List of observed dimension values.
        """
        profile_key = self._build_profile_key(entity_type, entity_id, dimension)

        with self._lock:
            value_set = self._value_sets.get(profile_key)
            if value_set is None:
                return []
            return value_set.get_all()

    def clear(self) -> None:
        """Remove all profiles and values (for testing)."""
        with self._lock:
            self._profiles.clear()
            self._value_sets.clear()
            self._value_counts.clear()

    def __len__(self) -> int:
        """Return the number of profiles."""
        with self._lock:
            return len(self._profiles)

    def __bool__(self) -> bool:
        """Return True - the service object is always truthy, even when empty.

        This prevents Python's default behavior of treating objects with __len__
        as falsy when len() returns 0, which would cause `service or default`
        to incorrectly evaluate to `default`.
        """
        return True
