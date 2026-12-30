\getenv name WORKER_NAME
\getenv password WORKER_PASSWORD
INSERT INTO worker (name, password)
VALUES (:'name', crypt(:'password', gen_salt('bf')))
ON CONFLICT (name) DO UPDATE SET password = EXCLUDED.password;
