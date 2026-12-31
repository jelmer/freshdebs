//! What came of the janitor's attempts to make packages.

use std::collections::BTreeMap;

use askama::Template;
use chrono::{Days, NaiveDate, Utc};
use janitor_types::api::runner::{RunListResponse, RunSummary};
use url::Url;

use crate::upstream::{Projects, Registry};

/// Number of days to show.
const DAYS: usize = 30;

/// The campaigns that make packages.
const CAMPAIGNS: [&str; 2] = ["debianize", "fresh-releases"];

/// Number of runs to ask the runner for at once.
const PAGE_SIZE: usize = 5000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Made a package for a project that is not in Debian.
    Created,
    /// Updated a package from Debian to a newer release.
    Updated,
    /// There was no new release to package.
    NothingToDo,
}

impl Outcome {
    /// In the order that they are stacked in, from the bottom.
    const ALL: [Outcome; 3] = [Outcome::Created, Outcome::Updated, Outcome::NothingToDo];

    /// The outcome of a run; None if it failed or wasn't an attempt to make
    /// a package.
    fn new(campaign: &str, result_code: &str) -> Option<Self> {
        let success = match campaign {
            "debianize" => Outcome::Created,
            "fresh-releases" => Outcome::Updated,
            _ => return None,
        };
        Some(match result_code {
            "success" => success,
            "nothing-to-do"
            | "nothing-new-to-do"
            | "newer-upstream-version-already-imported"
            | "no-upstream-releases"
            | "pre-release" => Outcome::NothingToDo,
            _ => return None,
        })
    }

    fn label(&self) -> &'static str {
        match self {
            Outcome::Created => "Newly packaged",
            Outcome::Updated => "Updated",
            Outcome::NothingToDo => "Nothing to do",
        }
    }

    /// Its class in the style sheet.
    fn class(&self) -> &'static str {
        match self {
            Outcome::Created => "created",
            Outcome::Updated => "updated",
            Outcome::NothingToDo => "nothing-to-do",
        }
    }
}

/// Number of attempts for each of `Outcome::ALL`.
type Counts = [usize; Outcome::ALL.len()];

/// What came of an attempt to make a package, or why it failed. None if the run was
/// for something else.
fn result(run: &RunSummary) -> Option<Result<Outcome, String>> {
    let campaign = run.campaign.as_str();
    if !CAMPAIGNS.contains(&campaign) {
        return None;
    }
    Some(Outcome::new(campaign, &run.result_code).ok_or_else(|| {
        let description = run.description.as_deref().unwrap_or_default();
        let reason = description.trim().lines().next();
        reason.unwrap_or(&run.result_code).to_string()
    }))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt {
    pub codebase: String,
    pub day: NaiveDate,
    pub outcome: Outcome,
}

/// The last time that the janitor tried to make a package from a codebase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastAttempt {
    pub day: NaiveDate,
    pub campaign: String,
    pub result_code: String,
    pub result: Result<Outcome, String>,
}

#[derive(Debug, Clone)]
pub struct Attempts {
    pub today: NaiveDate,
    /// Those that didn't fail, and finished in the last `DAYS` days.
    pub attempts: Vec<Attempt>,
    /// By codebase, including those that failed. Doesn't have all of those that
    /// are older than `DAYS` days.
    pub last: BTreeMap<String, LastAttempt>,
}

fn first_day(today: NaiveDate) -> NaiveDate {
    today - Days::new(DAYS as u64 - 1)
}

/// Fetch recent attempts from the janitor's runner.
pub async fn attempts(client: &reqwest::Client, runner_url: &Url) -> reqwest::Result<Attempts> {
    let url = format!("{}/runs", runner_url.as_str().trim_end_matches('/'));
    let today = Utc::now().date_naive();
    let mut attempts = Vec::new();
    let mut last = BTreeMap::new();
    for page in 0.. {
        let offset = page * PAGE_SIZE;
        let RunListResponse { runs } = client
            .get(format!("{url}?limit={PAGE_SIZE}&offset={offset}"))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        // The most recent ones come first.
        let is_last = runs.len() < PAGE_SIZE
            || runs
                .last()
                .is_some_and(|run| run.finish_time.date_naive() < first_day(today));
        for run in runs {
            let Some(result) = result(&run) else {
                continue;
            };
            let day = run.finish_time.date_naive();
            if let Ok(outcome) = result {
                attempts.push(Attempt {
                    codebase: run.codebase.to_string(),
                    day,
                    outcome,
                });
            }
            last.entry(run.codebase.to_string()).or_insert(LastAttempt {
                day,
                campaign: run.campaign.to_string(),
                result_code: run.result_code,
                result,
            });
        }
        if is_last {
            break;
        }
    }
    Ok(Attempts {
        today,
        attempts,
        last,
    })
}

impl Attempts {
    /// Number of attempts for projects from a registry on each day, oldest first.
    fn per_day(&self, projects: &Projects, registry: Registry) -> Vec<(NaiveDate, Counts)> {
        let days = first_day(self.today).iter_days().take(DAYS);
        let mut ret: BTreeMap<NaiveDate, Counts> = days.map(|day| (day, [0; 3])).collect();
        for attempt in &self.attempts {
            let project = projects.get(&attempt.codebase);
            if project.is_none_or(|project| project.registry != registry) {
                continue;
            }
            if let Some(counts) = ret.get_mut(&attempt.day) {
                counts[attempt.outcome as usize] += 1;
            }
        }
        ret.into_iter().collect()
    }
}

const PLOT_LEFT: usize = 44;
const PLOT_TOP: usize = 12;
const PLOT_HEIGHT: usize = 168;
const DAY_WIDTH: usize = 22;
const BAR_WIDTH: usize = 16;
/// Space between the parts of a bar.
const GAP: f64 = 2.0;
/// Radius of the corners at the top of a bar.
const RADIUS: f64 = 4.0;

struct Bar {
    /// Left side of the space for this day.
    x: usize,
    day: NaiveDate,
    counts: Counts,
    /// The parts with something in them: the outcome and its outline.
    parts: Vec<(Outcome, String)>,
}

/// A graph with a bar for each day.
#[derive(Template)]
#[template(path = "attempts.html")]
pub struct Chart {
    registry: Registry,
    bars: Vec<Bar>,
    totals: Counts,
    /// Labels of the horizontal lines, and where they are.
    ticks: Vec<(usize, f64)>,
}

/// Round numbers for the axis, up to at least `max`.
fn axis_values(max: usize) -> Vec<usize> {
    let steps = (0..).flat_map(|exponent| [1, 2, 5].map(|n| n * 10usize.pow(exponent)));
    let step = steps
        .into_iter()
        .find(|step| max.div_ceil(*step) <= 4)
        .expect("steps get larger than any number of runs");
    (0..=max.div_ceil(step).max(1)).map(|n| n * step).collect()
}

/// Outlines of the parts of a bar that has its left side at `x`.
fn parts(x: usize, counts: &Counts, height_of: impl Fn(usize) -> f64) -> Vec<(Outcome, String)> {
    let bottom = (PLOT_TOP + PLOT_HEIGHT) as f64;
    let total: usize = counts.iter().sum();
    let mut below = 0;
    let mut ret = Vec::new();
    for outcome in Outcome::ALL {
        let count = counts[outcome as usize];
        if count == 0 {
            continue;
        }
        let start = bottom - height_of(below);
        below += count;
        let is_top = below == total;
        let gap = if is_top { 0.0 } else { GAP };
        let height = (height_of(count) - gap).max(1.0);
        let radius = if is_top { RADIUS.min(height) } else { 0.0 };
        let side = height - radius;
        let top = BAR_WIDTH as f64 - 2.0 * radius;
        ret.push((
            outcome,
            format!(
                "M{x} {start:.1}v-{side:.1}q0-{radius:.1} {radius:.1}-{radius:.1}h{top:.1}\
                 q{radius:.1} 0 {radius:.1} {radius:.1}v{side:.1}z"
            ),
        ));
    }
    ret
}

impl Chart {
    pub fn new(attempts: &Attempts, projects: &Projects, registry: Registry) -> Self {
        let days = attempts.per_day(projects, registry);
        let totals = Outcome::ALL.map(|outcome| {
            days.iter()
                .map(|(_, counts)| counts[outcome as usize])
                .sum()
        });
        let max = days.iter().map(|(_, counts)| counts.iter().sum()).max();
        let values = axis_values(max.unwrap_or(0));
        let scale = PLOT_HEIGHT as f64 / values[values.len() - 1] as f64;
        let height_of = |count: usize| count as f64 * scale;
        let bars = days
            .into_iter()
            .enumerate()
            .map(|(i, (day, counts))| {
                let x = PLOT_LEFT + i * DAY_WIDTH;
                let left = x + (DAY_WIDTH - BAR_WIDTH) / 2;
                Bar {
                    x,
                    day,
                    parts: parts(left, &counts, height_of),
                    counts,
                }
            })
            .collect();
        let bottom = (PLOT_TOP + PLOT_HEIGHT) as f64;
        Self {
            registry,
            bars,
            totals,
            ticks: values
                .into_iter()
                .map(|value| (value, bottom - height_of(value)))
                .collect(),
        }
    }

    fn is_empty(&self) -> bool {
        self.totals.iter().all(|total| *total == 0)
    }

    fn width(&self) -> usize {
        PLOT_LEFT + self.bars.len() * DAY_WIDTH
    }

    /// Each week has a label, and today.
    fn has_label(&self, index: &usize) -> bool {
        (self.bars.len() - 1 - index).is_multiple_of(7)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{extract::Query, routing::get, Json, Router};

    #[test]
    fn test_outcome() {
        assert_eq!(Some(Outcome::Created), Outcome::new("debianize", "success"));
        assert_eq!(
            Some(Outcome::Updated),
            Outcome::new("fresh-releases", "success")
        );
        assert_eq!(
            Some(Outcome::NothingToDo),
            Outcome::new("fresh-releases", "nothing-to-do")
        );
        assert_eq!(None, Outcome::new("debianize", "worker-timeout"));
        assert_eq!(None, Outcome::new("control", "success"));
    }

    fn run(campaign: &str, result_code: &str, description: Option<&str>) -> RunSummary {
        serde_json::from_value(serde_json::json!({
            "id": "1",
            "codebase": "foo",
            "campaign": campaign,
            "result_code": result_code,
            "description": description,
            "start_time": Utc::now(),
            "finish_time": Utc::now(),
            "duration_seconds": 0,
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn test_pages() {
        let runs = |Query(page): Query<BTreeMap<String, usize>>| async move {
            let run = run("debianize", "success", None);
            let left = (PAGE_SIZE + 2) - page["offset"];
            Json(RunListResponse {
                runs: vec![run; left.min(page["limit"])],
            })
        };
        let app = Router::new().route("/runs", get(runs));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = reqwest::Client::new();
        let found = attempts(&client, &url.parse().unwrap()).await.unwrap();
        assert_eq!(PAGE_SIZE + 2, found.attempts.len());
    }

    #[test]
    fn test_axis_values() {
        assert_eq!(vec![0, 1], axis_values(0));
        assert_eq!(vec![0, 1, 2, 3], axis_values(3));
        assert_eq!(vec![0, 2, 4, 6], axis_values(5));
        assert_eq!(vec![0, 50, 100, 150], axis_values(130));
    }

    #[test]
    fn test_per_day() {
        let today: NaiveDate = "2026-12-29".parse().unwrap();
        let project = |url: &str| crate::upstream::Project::from_url(url.parse().unwrap()).unwrap();
        let projects = Projects::from([
            ("foo".to_string(), project("https://pypi.org/project/foo/")),
            ("bar".to_string(), project("https://crates.io/crates/bar")),
        ]);
        let attempt = |codebase: &str, day: NaiveDate, outcome| Attempt {
            codebase: codebase.to_string(),
            day,
            outcome,
        };
        let attempts = Attempts {
            today,
            attempts: vec![
                attempt("foo", today, Outcome::NothingToDo),
                attempt("foo", today, Outcome::Updated),
                attempt("foo", first_day(today), Outcome::NothingToDo),
                attempt("foo", first_day(today) - Days::new(1), Outcome::NothingToDo),
                attempt("bar", today, Outcome::Created),
                attempt("unknown", today, Outcome::Created),
            ],
            last: BTreeMap::new(),
        };
        let mut days = attempts.per_day(&projects, Registry::PyPI);
        assert_eq!(DAYS, days.len());
        days.retain(|(_, counts)| *counts != [0; 3]);
        assert_eq!(
            vec![
                ("2026-11-30".parse().unwrap(), [0, 0, 1]),
                (today, [0, 1, 1]),
            ],
            days
        );
    }

    #[test]
    fn test_parts() {
        assert_eq!(
            vec![
                (
                    Outcome::Updated,
                    "M10 180.0v-18.0q0-0.0 0.0-0.0h16.0q0.0 0 0.0 0.0v18.0z".to_string()
                ),
                (
                    Outcome::NothingToDo,
                    "M10 160.0v-6.0q0-4.0 4.0-4.0h8.0q4.0 0 4.0 4.0v6.0z".to_string()
                ),
            ],
            parts(10, &[0, 2, 1], |count| count as f64 * 10.0)
        );
    }

    #[test]
    fn test_result() {
        let result = |campaign: &str, result_code: &str, description: Option<&str>| {
            super::result(&run(campaign, result_code, description))
        };
        assert_eq!(
            result("debianize", "success", Some("log")),
            Some(Ok(Outcome::Created))
        );
        assert_eq!(result("control", "success", None), None);
        assert_eq!(
            result("debianize", "missing-file", Some("Missing file: foo\nmore")),
            Some(Err("Missing file: foo".to_string()))
        );
        for description in [None, Some("")] {
            assert_eq!(
                result("debianize", "missing-file", description),
                Some(Err("missing-file".to_string()))
            );
        }
    }
}
