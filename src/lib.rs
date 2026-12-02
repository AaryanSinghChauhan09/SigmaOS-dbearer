//! SigmaOS-dbearer — database client toolkit.
//!
//! Connection-string parsing for the SQL family, a typed result-table
//! model, and ordered migration management. The crate is transport-
//! agnostic: it produces validated plans that driver components
//! execute.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Errors from the toolkit.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DbearerError {
    #[error("invalid connection string: {0}")]
    BadConnString(String),
    #[error("unsupported scheme '{0}' (expected postgres, mysql, sqlite, or sigmaosdb)")]
    UnsupportedScheme(String),
    #[error("missing required parameter '{0}'")]
    MissingParam(&'static str),
    #[error("invalid port '{0}'")]
    BadPort(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("migration error: {0}")]
    Migration(String),
    #[error("parse error: {0}")]
    Parse(String),
}

/// Supported database families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DbKind {
    Postgres,
    Mysql,
    Sqlite,
    SigmaosDb,
}

impl DbKind {
    pub fn scheme(self) -> &'static str {
        match self {
            DbKind::Postgres => "postgres",
            DbKind::Mysql => "mysql",
            DbKind::Sqlite => "sqlite",
            DbKind::SigmaosDb => "sigmaosdb",
        }
    }

    fn from_scheme(s: &str) -> Option<Self> {
        match s {
            "postgres" | "postgresql" => Some(DbKind::Postgres),
            "mysql" | "mariadb" => Some(DbKind::Mysql),
            "sqlite" | "sqlite3" => Some(DbKind::Sqlite),
            "sigmaosdb" => Some(DbKind::SigmaosDb),
            _ => None,
        }
    }
}

/// A parsed connection string.
#[derive(Debug, Clone, PartialEq)]
pub struct Connection {
    pub kind: DbKind,
    pub user: Option<String>,
    pub password: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub database: Option<String>,
    pub params: BTreeMap<String, String>,
    /// For file-based engines (sqlite): the database file path.
    pub path: Option<PathBuf>,
}

impl Connection {
    /// Parse `scheme://[user[:pass]@]host[:port]/db?params` or
    /// `sqlite:///path/to.db`.
    pub fn parse(url: &str) -> Result<Self, DbearerError> {
        let (scheme, rest) = url
            .split_once("://")
            .ok_or_else(|| DbearerError::BadConnString("missing scheme".into()))?;
        let kind = DbKind::from_scheme(scheme)
            .ok_or_else(|| DbearerError::UnsupportedScheme(scheme.to_string()))?;

        let (authority_path, query) = match rest.split_once('?') {
            Some((a, q)) => (a, Some(q)),
            None => (rest, None),
        };

        let mut conn = Connection {
            kind,
            user: None,
            password: None,
            host: None,
            port: None,
            database: None,
            params: BTreeMap::new(),
            path: None,
        };

        if let Some(q) = query {
            for pair in q.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (k, v) = pair
                    .split_once('=')
                    .ok_or_else(|| DbearerError::BadConnString(format!("bad param '{pair}'")))?;
                conn.params.insert(k.to_string(), v.to_string());
            }
        }

        match kind {
            DbKind::Sqlite | DbKind::SigmaosDb => {
                // sqlite://:memory: | sqlite://relative.db | sqlite:///abs/path
                // (extra leading slashes collapse to the same absolute path)
                if authority_path == ":memory:" {
                    conn.path = Some(PathBuf::from(":memory:"));
                } else {
                    conn.path = Some(PathBuf::from(authority_path));
                }
            }
            _ => {
                let (authority, db) = match authority_path.split_once('/') {
                    Some((a, d)) => (a, Some(d.to_string())),
                    None => (authority_path, None),
                };
                conn.database = db;

                let (userinfo, hostport) = match authority.rsplit_once('@') {
                    Some((u, h)) => (Some(u), h),
                    None => (None, authority),
                };
                if let Some(ui) = userinfo {
                    let (u, p) = match ui.split_once(':') {
                        Some((u, p)) => (u, Some(p)),
                        None => (ui, None),
                    };
                    conn.user = Some(u.to_string());
                    conn.password = p.map(str::to_string);
                }
                let (host, port) = match hostport.rsplit_once(':') {
                    Some((h, ps)) => {
                        let port: u16 = ps
                            .parse()
                            .map_err(|_| DbearerError::BadPort(ps.to_string()))?;
                        (Some(h.to_string()), Some(port))
                    }
                    None => (Some(hostport.to_string()), None),
                };
                conn.host = host.filter(|h| !h.is_empty());
                conn.port = port;
            }
        }
        Ok(conn)
    }

    /// Validate that required fields for the engine are present.
    pub fn validate(&self) -> Result<(), DbearerError> {
        match self.kind {
            DbKind::Sqlite | DbKind::SigmaosDb => {
                if self
                    .path
                    .as_ref()
                    .map(|p| p.as_os_str().is_empty())
                    .unwrap_or(true)
                {
                    return Err(DbearerError::MissingParam("path"));
                }
            }
            _ => {
                if self.host.is_none() {
                    return Err(DbearerError::MissingParam("host"));
                }
                if self.database.is_none() {
                    return Err(DbearerError::MissingParam("database"));
                }
            }
        }
        Ok(())
    }

    /// Redact the password for safe display/logging.
    pub fn redacted(&self) -> String {
        let mut c = self.clone();
        c.password = c.password.map(|_| "***".to_string());
        match c.kind {
            DbKind::Sqlite | DbKind::SigmaosDb => {
                format!("{}://{}", c.kind.scheme(), c.path.unwrap().display())
            }
            _ => {
                let auth = match (&c.user, &c.password) {
                    (Some(u), Some(p)) => format!("{u}:{p}@"),
                    (Some(u), None) => format!("{u}@"),
                    _ => String::new(),
                };
                let hp = match (c.host, c.port) {
                    (Some(h), Some(p)) => format!("{h}:{p}"),
                    (Some(h), None) => h,
                    _ => String::new(),
                };
                format!(
                    "{}://{}{}{}",
                    c.kind.scheme(),
                    auth,
                    hp,
                    c.database.map(|d| format!("/{d}")).unwrap_or_default()
                )
            }
        }
    }
}

/// A single column definition in a result set.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Column {
    pub name: String,
    pub db_type: String,
    pub nullable: bool,
}

/// One row of values, keyed by column name for ergonomic access.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub values: BTreeMap<String, Value>,
}

/// Scalar cell value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Value {
    Null,
    Int(i64),
    Float(f64),
    Text(String),
    Bool(bool),
    Bytes(Vec<u8>),
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Text(s) => Some(s),
            _ => None,
        }
    }
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }
}

/// A query result set.
#[derive(Debug, Clone, PartialEq)]
pub struct ResultSet {
    pub columns: Vec<Column>,
    pub rows: Vec<Row>,
    pub rows_affected: Option<u64>,
}

impl ResultSet {
    pub fn new(columns: Vec<Column>) -> Self {
        Self {
            columns,
            rows: Vec::new(),
            rows_affected: None,
        }
    }

    pub fn push_row(&mut self, values: BTreeMap<String, Value>) {
        self.rows.push(Row { values });
    }

    /// Cell access by (row, column-name).
    pub fn get(&self, row: usize, column: &str) -> Option<&Value> {
        self.rows.get(row)?.values.get(column)
    }

    /// Validate a row against the declared schema (defensive check
    /// before handing results to callers).
    pub fn validate_row(&self, row: &Row) -> Result<(), DbearerError> {
        for col in &self.columns {
            match row.values.get(&col.name) {
                None => {
                    if !col.nullable {
                        return Err(DbearerError::Parse(format!(
                            "missing non-nullable column '{}'",
                            col.name
                        )));
                    }
                }
                Some(Value::Null) if !col.nullable => {
                    return Err(DbearerError::Parse(format!(
                        "null in non-nullable column '{}'",
                        col.name
                    )));
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// A pending schema migration.
#[derive(Debug, Clone, PartialEq)]
pub struct Migration {
    /// Monotonic version number.
    pub version: u32,
    pub name: String,
    /// SQL statements to apply, in order.
    pub statements: Vec<String>,
    /// When set, migration runs only on this engine.
    pub engine: Option<DbKind>,
}

/// Ordered migration runner state.
#[derive(Debug, Default)]
pub struct MigrationRunner {
    applied: Vec<u32>,
}

impl MigrationRunner {
    pub fn new() -> Self {
        Self::default()
    }

    /// Load previously applied versions (e.g. from a tracking table).
    pub fn with_applied(mut self, versions: Vec<u32>) -> Self {
        self.applied = versions;
        self
    }

    /// Pending migrations for `kind`, sorted by version, excluding
    /// already-applied ones. Fails on duplicate versions.
    pub fn pending<'a>(
        &self,
        kind: DbKind,
        migrations: &'a [Migration],
    ) -> Result<Vec<&'a Migration>, DbearerError> {
        let mut seen = std::collections::BTreeSet::new();
        let mut out: Vec<&Migration> = migrations
            .iter()
            .filter(|m| m.engine.is_none() || m.engine == Some(kind))
            .filter(|m| {
                if !seen.insert(m.version) {
                    return false; // duplicates handled below
                }
                !self.applied.contains(&m.version)
            })
            .collect();
        // Detect duplicates explicitly.
        let mut counts = std::collections::BTreeMap::new();
        for m in migrations
            .iter()
            .filter(|m| m.engine.is_none() || m.engine == Some(kind))
        {
            *counts.entry(m.version).or_insert(0u32) += 1;
        }
        if let Some((v, _)) = counts.iter().find(|(_, c)| **c > 1) {
            return Err(DbearerError::Migration(format!(
                "duplicate migration version {v}"
            )));
        }
        out.sort_by_key(|m| m.version);
        Ok(out)
    }

    /// Mark versions applied after successful execution.
    pub fn mark_applied(&mut self, versions: &[u32]) {
        self.applied.extend_from_slice(versions);
        self.applied.sort_unstable();
        self.applied.dedup();
    }

    pub fn applied(&self) -> &[u32] {
        &self.applied
    }
}

/// Load migrations from a directory of `NNNN_name.sql` files.
pub fn load_migrations(dir: &Path, kind: DbKind) -> Result<Vec<Migration>, DbearerError> {
    let mut migrations = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("sql") {
            continue;
        }
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| DbearerError::Migration("non-utf8 filename".into()))?;
        let (version_str, name) = file_name
            .split_once('_')
            .ok_or_else(|| DbearerError::Migration(format!("bad migration name '{file_name}'")))?;
        let version: u32 = version_str
            .trim_end_matches(".sql")
            .parse()
            .map_err(|_| DbearerError::Migration(format!("bad version in '{file_name}'")))?;
        // name still has .sql suffix — strip it
        let name = name.trim_end_matches(".sql").to_string();
        let sql = std::fs::read_to_string(&path)?;
        let statements: Vec<String> = sql
            .split(';')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        migrations.push(Migration {
            version,
            name,
            statements,
            engine: Some(kind),
        });
    }
    migrations.sort_by_key(|m| m.version);
    Ok(migrations)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_postgres_url() {
        // Arrange
        let url = "postgres://alice:s3cret@db.example.com:5433/analytics?sslmode=require";
        // Act
        let c = Connection::parse(url).unwrap();
        // Assert
        assert_eq!(c.kind, DbKind::Postgres);
        assert_eq!(c.user.as_deref(), Some("alice"));
        assert_eq!(c.password.as_deref(), Some("s3cret"));
        assert_eq!(c.host.as_deref(), Some("db.example.com"));
        assert_eq!(c.port, Some(5433));
        assert_eq!(c.database.as_deref(), Some("analytics"));
        assert_eq!(c.params.get("sslmode").map(String::as_str), Some("require"));
        c.validate().unwrap();
    }

    #[test]
    fn parse_sqlite_paths() {
        // Arrange & Act & Assert
        let abs = Connection::parse("sqlite:////var/lib/app.db").unwrap();
        assert_eq!(abs.path, Some(PathBuf::from("/var/lib/app.db")));
        let rel = Connection::parse("sqlite://data/app.db").unwrap();
        assert_eq!(rel.path, Some(PathBuf::from("data/app.db")));
        let mem = Connection::parse("sqlite://:memory:").unwrap();
        assert_eq!(mem.path, Some(PathBuf::from(":memory:")));
    }

    #[test]
    fn parse_rejects_bad_inputs() {
        // Arrange & Act & Assert
        assert!(matches!(
            Connection::parse("notaurl"),
            Err(DbearerError::BadConnString(_))
        ));
        assert!(matches!(
            Connection::parse("oracle://h/db"),
            Err(DbearerError::UnsupportedScheme(_))
        ));
        assert!(matches!(
            Connection::parse("postgres://h:abc/db"),
            Err(DbearerError::BadPort(_))
        ));
        assert!(Connection::parse("postgres://h")
            .unwrap()
            .validate()
            .is_err());
    }

    #[test]
    fn redacted_hides_password() {
        // Arrange
        let c = Connection::parse("postgres://u:p@h:5432/db").unwrap();
        // Act
        let r = c.redacted();
        // Assert
        assert!(!r.contains(":p@"));
        assert!(r.contains("***"));
    }

    #[test]
    fn resultset_access_and_validation() {
        // Arrange
        let mut rs = ResultSet::new(vec![
            Column {
                name: "id".into(),
                db_type: "int".into(),
                nullable: false,
            },
            Column {
                name: "note".into(),
                db_type: "text".into(),
                nullable: true,
            },
        ]);
        let mut row = BTreeMap::new();
        row.insert("id".to_string(), Value::Int(1));
        rs.push_row(row);
        // Act & Assert
        assert_eq!(rs.get(0, "id"), Some(&Value::Int(1)));
        assert!(rs.validate_row(&rs.rows[0].clone()).is_ok());
        let mut bad = BTreeMap::new();
        bad.insert("id".to_string(), Value::Null);
        assert!(rs.validate_row(&Row { values: bad }).is_err());
    }

    #[test]
    fn migrations_pending_sorted_and_filtered() {
        // Arrange
        let m = vec![
            Migration {
                version: 2,
                name: "b".into(),
                statements: vec![],
                engine: None,
            },
            Migration {
                version: 1,
                name: "a".into(),
                statements: vec![],
                engine: Some(DbKind::Postgres),
            },
            Migration {
                version: 3,
                name: "c".into(),
                statements: vec![],
                engine: Some(DbKind::Mysql),
            },
        ];
        let runner = MigrationRunner::new().with_applied(vec![1]);
        // Act
        let pending = runner.pending(DbKind::Postgres, &m).unwrap();
        // Assert: v1 applied; v3 is mysql-only; only v2 remains
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].version, 2);
    }

    #[test]
    fn migrations_reject_duplicates() {
        // Arrange
        let m = vec![
            Migration {
                version: 1,
                name: "a".into(),
                statements: vec![],
                engine: None,
            },
            Migration {
                version: 1,
                name: "b".into(),
                statements: vec![],
                engine: None,
            },
        ];
        // Act & Assert
        assert!(MigrationRunner::new()
            .pending(DbKind::Postgres, &m)
            .is_err());
    }

    #[test]
    fn load_migrations_parses_files() {
        // Arrange
        let dir = std::env::temp_dir().join("sigmaos-dbearer-migrations");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("0001_init.sql"),
            "CREATE TABLE t (id INT);\nINSERT INTO t VALUES (1);",
        )
        .unwrap();
        std::fs::write(dir.join("0002_more.sql"), "ALTER TABLE t ADD c TEXT;").unwrap();
        std::fs::write(dir.join("notes.txt"), "ignored").unwrap();
        // Act
        let m = load_migrations(&dir, DbKind::Postgres).unwrap();
        // Assert
        assert_eq!(m.len(), 2);
        assert_eq!(m[0].version, 1);
        assert_eq!(m[0].name, "init");
        assert_eq!(m[0].statements.len(), 2);
        assert_eq!(m[1].version, 2);
    }
}
