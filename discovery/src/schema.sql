-- Postgres can't run some of these twice at the same time. The number is arbitrary.
SELECT pg_advisory_xact_lock(7213964);
-- Upstream projects seen by discovery. Lives next to the janitor's own tables.
CREATE TABLE IF NOT EXISTS upstream_project (
   registry text not null,
   name text not null,
   -- position in the registry by popularity, starting at 1
   rank integer not null,
   downloads bigint not null,
   version text,
   repository_url text,
   -- source package in Debian and the upstream version of it
   debian_source text,
   debian_version text,
   -- why there is nothing to do; null if there is a candidate
   skip_reason text,
   -- the last candidate, and what its value was based on
   codebase text,
   queued_version text,
   value bigint,
   fixed_vulnerabilities integer,
   open_vulnerabilities integer,
   reverse_dependencies bigint,
   last_seen timestamp not null default now(),
   -- when it was last one of the most popular ones
   ranked_at timestamp,
   -- what Repology calls it, if that knows it
   repology_project text,
   primary key (registry, name)
);
CREATE INDEX IF NOT EXISTS upstream_project_repology ON upstream_project (repology_project);
CREATE INDEX IF NOT EXISTS upstream_project_codebase ON upstream_project (codebase);

-- What "discover repology" takes from the database of Repology.
-- Projects that at least one distribution has.
CREATE TABLE IF NOT EXISTS repology_project (
   name text not null primary key,
   distributions text[] not null
);
-- Upstream repositories of those, as in repository::normalize.
CREATE TABLE IF NOT EXISTS repology_repository (
   url text not null,
   project text not null,
   primary key (url, project)
);
-- What Repology calls projects on a registry, whether or not distributions have
-- them. The name is in the form in which the registry compares names, and the
-- spelling is what it shows.
CREATE TABLE IF NOT EXISTS repology_name (
   registry text not null,
   name text not null,
   project text not null,
   spelling text not null,
   primary key (registry, name, project)
);
-- Versions of projects that have a vulnerability.
CREATE TABLE IF NOT EXISTS repology_vulnerability (
   project text not null,
   cve text not null,
   start_version text,
   end_version text,
   start_excluded boolean not null,
   end_excluded boolean not null
);
CREATE INDEX IF NOT EXISTS repology_vulnerability_project ON repology_vulnerability (project);

-- The web site only gets to read what it needs.
DO $$ BEGIN
   CREATE ROLE freshdebs_site LOGIN;
EXCEPTION WHEN duplicate_object THEN
   NULL;
END $$;
GRANT SELECT (codebase, repology_project) ON upstream_project TO freshdebs_site;
