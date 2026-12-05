package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"
	berrors "go.etcd.io/bbolt/errors"
)

// Bolt is a Store in a single bbolt file: pure Go (no cgo, so static
// builds work), ACID, one writer, and a tiny dependency for two tables.
//
// Layout:
//
//	meta        "schema" -> "1"
//	phones      phone id -> JSON Phone
//	tokens      APNs token -> phone id (uniqueness index)
//	revocations phone id -> bucket{ desktop id -> JSON revocation }
type Bolt struct {
	db *bolt.DB
}

var (
	bMeta   = []byte("meta")
	bPhones = []byte("phones")
	bTokens = []byte("tokens")
	bRevs   = []byte("revocations")
)

const schemaVersion = "1"

// OpenBolt opens (or creates) the database at path with mode 0600.
func OpenBolt(path string) (*Bolt, error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bMeta, bPhones, bTokens, bRevs} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		meta := tx.Bucket(bMeta)
		switch v := meta.Get([]byte("schema")); {
		case v == nil:
			return meta.Put([]byte("schema"), []byte(schemaVersion))
		case string(v) != schemaVersion:
			return fmt.Errorf("unsupported schema version %q", v)
		}
		return nil
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Bolt{db: db}, nil
}

func getPhone(tx *bolt.Tx, id string) (*Phone, error) {
	raw := tx.Bucket(bPhones).Get([]byte(id))
	if raw == nil {
		return nil, nil
	}
	var p Phone
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("decode phone: %w", err)
	}
	return &p, nil
}

func (s *Bolt) Register(p Phone) (Phone, error) {
	var out Phone
	err := s.db.Update(func(tx *bolt.Tx) error {
		var err error
		out, err = registerTx(tx, p)
		return err
	})
	return out, err
}

func (s *Bolt) TakeToken(p Phone) (Phone, error) {
	var out Phone
	err := s.db.Update(func(tx *bolt.Tx) error {
		holder := string(tx.Bucket(bTokens).Get([]byte(p.Token)))
		if holder != "" && holder != p.ID {
			if self, err := getPhone(tx, p.ID); err != nil {
				return err
			} else if self != nil && !bytes.Equal(self.SigPub, p.SigPub) {
				return ErrKeyMismatch
			}
			old, err := getPhone(tx, holder)
			if err != nil {
				return err
			}
			if old != nil {
				if err := deletePhoneTx(tx, old); err != nil {
					return err
				}
			} else if err := tx.Bucket(bTokens).Delete([]byte(p.Token)); err != nil {
				return err
			}
			if err := tx.Bucket(bRevs).DeleteBucket([]byte(holder)); err != nil && !errors.Is(err, berrors.ErrBucketNotFound) {
				return err
			}
		}
		var err error
		out, err = registerTx(tx, p)
		return err
	})
	return out, err
}

func registerTx(tx *bolt.Tx, p Phone) (Phone, error) {
	var out Phone
	err := func() error {
		old, err := getPhone(tx, p.ID)
		if err != nil {
			return err
		}
		tokens := tx.Bucket(bTokens)
		np, err := merge(old, p, string(tokens.Get([]byte(p.Token))))
		if err != nil {
			return err
		}
		if old != nil && old.Token != np.Token {
			if err := tokens.Delete([]byte(old.Token)); err != nil {
				return err
			}
		}
		raw, err := json.Marshal(np)
		if err != nil {
			return err
		}
		if err := tx.Bucket(bPhones).Put([]byte(np.ID), raw); err != nil {
			return err
		}
		out = np
		return tokens.Put([]byte(np.Token), []byte(np.ID))
	}()
	return out, err
}

func (s *Bolt) Phone(id string) (Phone, error) {
	var out *Phone
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		out, err = getPhone(tx, id)
		return err
	})
	if err != nil {
		return Phone{}, err
	}
	if out == nil {
		return Phone{}, ErrNotFound
	}
	return *out, nil
}

func deletePhoneTx(tx *bolt.Tx, p *Phone) error {
	tokens := tx.Bucket(bTokens)
	if string(tokens.Get([]byte(p.Token))) == p.ID {
		if err := tokens.Delete([]byte(p.Token)); err != nil {
			return err
		}
	}
	return tx.Bucket(bPhones).Delete([]byte(p.ID))
}

func (s *Bolt) DeletePhone(id string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		p, err := getPhone(tx, id)
		if err != nil {
			return err
		}
		if p != nil {
			if err := deletePhoneTx(tx, p); err != nil {
				return err
			}
		}
		err = tx.Bucket(bRevs).DeleteBucket([]byte(id))
		if errors.Is(err, berrors.ErrBucketNotFound) {
			return nil
		}
		return err
	})
}

func (s *Bolt) DeletePhoneIfToken(id, token string) (bool, error) {
	deleted := false
	err := s.db.Update(func(tx *bolt.Tx) error {
		p, err := getPhone(tx, id)
		if err != nil || p == nil || p.Token != token {
			return err
		}
		deleted = true
		if b := tx.Bucket(bRevs).Bucket([]byte(id)); b != nil {
			if err := touchRevocations(b, p.Updated); err != nil {
				return err
			}
		}
		return deletePhoneTx(tx, p)
	})
	return deleted, err
}

func touchRevocations(b *bolt.Bucket, at time.Time) error {
	type kv struct{ k, v []byte }
	var upd []kv
	err := b.ForEach(func(k, v []byte) error {
		var r revocation
		if err := json.Unmarshal(v, &r); err != nil {
			return err
		}
		if r.Updated.Before(at) {
			r.Updated = at
			raw, err := json.Marshal(r)
			if err != nil {
				return err
			}
			upd = append(upd, kv{append([]byte(nil), k...), raw})
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, e := range upd {
		if err := b.Put(e.k, e.v); err != nil {
			return err
		}
	}
	return nil
}

func (s *Bolt) TokenOwner(token string) (string, error) {
	var owner string
	err := s.db.View(func(tx *bolt.Tx) error {
		id := tx.Bucket(bTokens).Get([]byte(token))
		if id == nil {
			return nil
		}
		p, err := getPhone(tx, string(id))
		if err != nil || p == nil || p.Token != token {
			return err
		}
		owner = p.ID
		return nil
	})
	return owner, err
}

func (s *Bolt) Revoke(phone, desktop string, before int64, now time.Time) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b, err := tx.Bucket(bRevs).CreateBucketIfNotExists([]byte(phone))
		if err != nil {
			return err
		}
		var cur revocation
		if raw := b.Get([]byte(desktop)); raw != nil {
			if err := json.Unmarshal(raw, &cur); err != nil {
				return err
			}
		}
		if before > cur.Before {
			cur.Before = before
		}
		cur.Updated = now
		raw, err := json.Marshal(cur)
		if err != nil {
			return err
		}
		return b.Put([]byte(desktop), raw)
	})
}

func (s *Bolt) RevokedBefore(phone, desktop string) (int64, error) {
	var before int64
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bRevs).Bucket([]byte(phone))
		if b == nil {
			return nil
		}
		raw := b.Get([]byte(desktop))
		if raw == nil {
			return nil
		}
		var r revocation
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		before = r.Before
		return nil
	})
	return before, err
}

func (s *Bolt) Sweep(cutoff time.Time) (int, error) {
	n := 0
	err := s.db.Update(func(tx *bolt.Tx) error {
		var stale []*Phone
		err := tx.Bucket(bPhones).ForEach(func(_, v []byte) error {
			var p Phone
			if err := json.Unmarshal(v, &p); err != nil {
				return err
			}
			if p.Updated.Before(cutoff) {
				stale = append(stale, &p)
			}
			return nil
		})
		if err != nil {
			return err
		}
		for _, p := range stale {
			if err := deletePhoneTx(tx, p); err != nil {
				return err
			}
		}
		n = len(stale)

		revs := tx.Bucket(bRevs)
		var emptied [][]byte
		err = revs.ForEachBucket(func(phone []byte) error {
			if tx.Bucket(bPhones).Get(phone) != nil {
				return nil
			}
			b := revs.Bucket(phone)
			var drop [][]byte
			if err := b.ForEach(func(k, v []byte) error {
				var r revocation
				if err := json.Unmarshal(v, &r); err != nil {
					return err
				}
				if r.Updated.Before(cutoff) {
					drop = append(drop, append([]byte(nil), k...))
				}
				return nil
			}); err != nil {
				return err
			}
			for _, k := range drop {
				if err := b.Delete(k); err != nil {
					return err
				}
			}
			if k, _ := b.Cursor().First(); k == nil {
				emptied = append(emptied, append([]byte(nil), phone...))
			}
			return nil
		})
		if err != nil {
			return err
		}
		for _, phone := range emptied {
			if err := revs.DeleteBucket(phone); err != nil {
				return err
			}
		}
		return nil
	})
	return n, err
}

func (s *Bolt) Close() error { return s.db.Close() }
