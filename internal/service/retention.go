package service

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Count the encrypted payload, including its GCM tag, before base64 transport encoding.
const accountQuota = 100 << 20
const maxVaultEncoded = (accountQuota*4 + 2) / 3
const maxVaultRequest = maxVaultEncoded + 4096

// The caller holds the account row lock. Evictions and the write which caused
// them commit together and each change receives its own ordered cursor.
func rollHistory(ctx context.Context, tx pgx.Tx, account string) error {
	var used int64
	if err := tx.QueryRow(ctx, `SELECT coalesce(sum(payload_bytes),0) FROM vaults WHERE account_id=$1`, account).Scan(&used); err != nil || used <= accountQuota {
		return err
	}
	var needed int64 = used - accountQuota
	rows, err := tx.Query(ctx, `SELECT scope,payload_bytes FROM vaults WHERE account_id=$1 AND ciphertext IS NOT NULL AND
		(starts_with(scope,'archive-chunk:') OR starts_with(scope,'dm-chunk:'))
		ORDER BY coalesce(history_time, (extract(epoch FROM updated_at)*1000)::bigint),scope`, account)
	if err != nil {
		return err
	}
	var victims []string
	for needed > 0 && rows.Next() {
		var scope string
		var size int64
		if err := rows.Scan(&scope, &size); err != nil {
			rows.Close()
			return err
		}
		needed -= size
		victims = append(victims, scope)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if needed > 0 {
		return problem(413, "sync_settings_exceed_100_mib")
	}
	_, err = tx.Exec(ctx, `WITH seq AS (
		UPDATE accounts SET vault_sequence=vault_sequence+cardinality($2::text[]) WHERE id=$1 RETURNING vault_sequence-cardinality($2::text[]) AS base
	), cuts AS (SELECT scope,pos FROM unnest($2::text[]) WITH ORDINALITY AS cut(scope,pos))
	UPDATE vaults v SET ciphertext=NULL, revision=revision+1,change_sequence=seq.base+cuts.pos,
		pruned_through=coalesce(v.history_time,(extract(epoch FROM v.updated_at)*1000)::bigint)
	FROM seq,cuts WHERE v.account_id=$1 AND v.scope=cuts.scope`, account, victims)
	return err
}
