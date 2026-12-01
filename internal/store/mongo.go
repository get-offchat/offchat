package store

import (
	"context"
	"errors"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/writeconcern"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/connstring"
)

// MongoDB: collection vault_state holds {_id: "vault", revision, doc_json}; collection audit holds one
// {recorded_at, record} per record. The document is stored as a JSON string because item names may
// contain "." which MongoDB treats specially in field paths. Writes use majority write concern with
// journaling. The database is the one in the URL, else "offchat".
type mongoVault struct {
	client *mongo.Client
	col    *mongo.Collection
}

type mongoAudit struct{ col *mongo.Collection }

func openMongo(ctx context.Context, url string) (Vault, Audit, error) {
	opts := options.Client().ApplyURI(url).SetServerSelectionTimeout(5 * time.Second)
	client, err := mongo.Connect(opts)
	if err != nil {
		return nil, nil, err
	}
	if err := client.Ping(ctx, nil); err != nil {
		_ = client.Disconnect(ctx)
		return nil, nil, err
	}
	name := "offchat"
	if cs, err := connstring.ParseAndValidate(url); err == nil && cs.Database != "" {
		name = cs.Database
	}
	journal := true
	wc := &writeconcern.WriteConcern{W: "majority", Journal: &journal}
	db := client.Database(name, options.Database().SetWriteConcern(wc))
	return &mongoVault{client: client, col: db.Collection("vault_state")}, &mongoAudit{col: db.Collection("audit")}, nil
}

func (v *mongoVault) Load(ctx context.Context) ([]byte, int64, error) {
	var found struct {
		Revision int64  `bson:"revision"`
		DocJSON  string `bson:"doc_json"`
	}
	err := v.col.FindOne(ctx, bson.D{{Key: "_id", Value: "vault"}}).Decode(&found)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	return []byte(found.DocJSON), found.Revision, nil
}

func (v *mongoVault) Save(ctx context.Context, doc []byte, expected int64) (int64, error) {
	next := expected + 1
	if expected == 0 {
		_, err := v.col.InsertOne(ctx, bson.D{{Key: "_id", Value: "vault"}, {Key: "revision", Value: next}, {Key: "doc_json", Value: string(doc)}})
		if mongo.IsDuplicateKeyError(err) {
			return 0, ErrConflict
		}
		return next, err
	}
	res, err := v.col.UpdateOne(ctx,
		bson.D{{Key: "_id", Value: "vault"}, {Key: "revision", Value: expected}},
		bson.D{{Key: "$set", Value: bson.D{{Key: "revision", Value: next}, {Key: "doc_json", Value: string(doc)}}}})
	if err != nil {
		return 0, err
	}
	if res.MatchedCount != 1 {
		return 0, ErrConflict
	}
	return next, nil
}

func (v *mongoVault) Close() error { return v.client.Disconnect(context.Background()) }

func (a *mongoAudit) Append(ctx context.Context, record []byte) error {
	_, err := a.col.InsertOne(ctx, bson.D{{Key: "recorded_at", Value: time.Now().UTC()}, {Key: "record", Value: string(record)}})
	return err
}

// Close does nothing: the vault store owns the shared client.
func (a *mongoAudit) Close() error { return nil }
