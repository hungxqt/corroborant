//! Engagement lifecycle states. The transition rules live in `corro-kernel` (INV-4).

/// Lifecycle state of an engagement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EngagementStatus {
    /// Being prepared; may execute.
    Draft,
    /// Authorised work in progress; may execute.
    Active,
    /// Work finished; may not execute.
    Completed,
    /// Terminal; may not execute.
    Archived,
}

impl EngagementStatus {
    /// Every status, in lifecycle order.
    pub const ALL: [Self; 4] = [Self::Draft, Self::Active, Self::Completed, Self::Archived];

    /// Stable lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Active => "active",
            Self::Completed => "completed",
            Self::Archived => "archived",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_stable() {
        let names: Vec<&str> = EngagementStatus::ALL.iter().map(|s| s.as_str()).collect();
        assert_eq!(names, ["draft", "active", "completed", "archived"]);
    }
}
