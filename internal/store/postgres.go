package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PostgreSQL: one row holds the vault (id = 1), one row per audit record. Compare-and-swap is a single
// UPDATE ... WHERE revision = expected, so it needs no explicit transaction.
const postgresSchema = `
CREATE TABLE IF NOT EXISTS offchat_vault (
    id       smallint PRIMARY KEY CHECK (id = 1),
    revision bigint   NOT NULL,
    doc      jsonb    NOT NULL
);
CREATE TABLE IF NOT EXISTS offchat_audit (
    id          bigserial   PRIMARY KEY,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    record      jsonb       NOT NULL
);`

type postgresVault struct{ pool *pgxpool.Pool }

type postgresAudit struct{ pool *pgxpool.Pool }

func openPostgres(ctx context.Context, url string) (Vault, Audit, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, nil, err
	}
	if _, err := pool.Exec(ctx, postgresSchema); err != nil {
		pool.Close()
		return nil, nil, err
	}
	return &postgresVault{pool}, &postgresAudit{pool}, nil
}

func (v *postgresVault) Load(ctx context.Context) ([]byte, int64, error) {
	var doc []byte
	var revision int64
	err := v.pool.QueryRow(ctx, `SELECT doc::text, revision FROM offchat_vault WHERE id = 1`).Scan(&doc, &revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, nil
	}
	return doc, revision, err
}

func (v *postgresVault) Save(ctx context.Context, doc []byte, expected int64) (int64, error) {
	sql := `UPDATE offchat_vault SET revision = $1, doc = $2 WHERE id = 1 AND revision = $3`
	args := []any{expected + 1, string(doc), expected}
	if expected == 0 {
		sql = `INSERT INTO offchat_vault (id, revision, doc) VALUES (1, $1, $2) ON CONFLICT (id) DO NOTHING`
		args = args[:2]
	}
	tag, err := v.pool.Exec(ctx, sql, args...)
	if err != nil {
		return 0, err
	}
	if tag.RowsAffected() != 1 {
		return 0, ErrConflict
	}
	return expected + 1, nil
}

func (v *postgresVault) Close() error { v.pool.Close(); return nil }

func (a *postgresAudit) Append(ctx context.Context, record []byte) error {
	_, err := a.pool.Exec(ctx, `INSERT INTO offchat_audit (record) VALUES ($1)`, string(record))
	return err
}

// Close does nothing: the vault store owns the shared pool.
func (a *postgresAudit) Close() error { return nil }
