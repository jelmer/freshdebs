//! How much candidates are worth, which decides in what order they run.

use crate::MAX_RANK;

/// What a candidate does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Package something that isn't in Debian.
    Debianize,
    /// Update a package that is out of date in Debian.
    NewUpstream,
}

impl Action {
    /// A package that is missing is worth more than one that is merely old.
    fn weight(&self) -> f64 {
        match self {
            Action::Debianize => 1.0,
            Action::NewUpstream => 0.5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Factors {
    pub action: Action,
    /// Position by popularity in the registry, starting at 1. Download counts
    /// of different registries can't be compared.
    pub rank: u32,
    /// Vulnerabilities in what is packaged now, by us or in Debian, that the
    /// latest version doesn't have.
    pub fixed_vulnerabilities: u32,
    /// Vulnerabilities in Debian's package that the latest version may have a fix for.
    pub open_vulnerabilities: u32,
    /// Number of projects that depend on this one, if known.
    pub reverse_dependencies: Option<u64>,
}

impl Factors {
    pub fn value(&self) -> i64 {
        // From 100 for the most popular project down to 0.
        let popularity =
            100.0 * (1.0 - f64::from(self.rank.max(1)).ln() / f64::from(MAX_RANK).ln()).max(0.0);
        // The most that an update can get otherwise is 75, and a new package 150. Fixes
        // go before all of those, and what may be one goes before the other updates.
        let vulnerabilities = match (self.fixed_vulnerabilities, self.open_vulnerabilities) {
            (0, 0) => 0.0,
            (0, _) => 80.0,
            (fixed, _) => 160.0 + 10.0 * f64::from(fixed.min(5)),
        };
        // 10 for every factor of ten, up to 50.
        let reverse_dependencies =
            (10.0 * (self.reverse_dependencies.unwrap_or(0) as f64 + 1.0).log10()).min(50.0);
        let value = self.action.weight() * (popularity + reverse_dependencies) + vulnerabilities;
        // The runner rejects candidates with a value of 0.
        (value.round() as i64).max(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEAST: Factors = Factors {
        action: Action::Debianize,
        rank: MAX_RANK,
        fixed_vulnerabilities: 0,
        open_vulnerabilities: 0,
        reverse_dependencies: None,
    };

    #[test]
    fn test_popularity() {
        let value = |rank| Factors { rank, ..LEAST }.value();
        assert_eq!([100, 75, 50, 25, 1], [1, 10, 100, 1000, 10_000].map(value));
    }

    #[test]
    fn test_vulnerabilities() {
        let value = |(fixed_vulnerabilities, open_vulnerabilities)| {
            Factors {
                fixed_vulnerabilities,
                open_vulnerabilities,
                ..LEAST
            }
            .value()
        };
        let counts = [(0, 0), (0, 1), (1, 1), (5, 0), (50, 0)];
        assert_eq!([1, 80, 170, 210, 210], counts.map(value));
    }

    #[test]
    fn test_reverse_dependencies() {
        let value = |n| {
            Factors {
                reverse_dependencies: Some(n),
                ..LEAST
            }
            .value()
        };
        assert_eq!([1, 10, 30, 50], [0, 9, 999, 10_000_000].map(value));
    }

    #[test]
    fn test_action() {
        let factors = Factors {
            action: Action::NewUpstream,
            rank: 1,
            fixed_vulnerabilities: 1,
            open_vulnerabilities: 0,
            reverse_dependencies: Some(999),
        };
        assert_eq!(235, factors.value());
    }
}
