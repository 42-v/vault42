package service

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/42-v/vault42/internal/config"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
)

// Sentinel errors returned by BlobService methods.
var (
	ErrBlobTooSmall  = errors.New("blob too small")
	ErrBlobTooLarge  = errors.New("blob too large")
	ErrQuotaExceeded = errors.New("storage quota exceeded")
	ErrBlobNotFound  = errors.New("blob not found")
)

// BlobConfig holds blob storage limits.
type BlobConfig struct {
	MinBlobSize     int // min single blob size in bytes
	MaxBlobSize     int // max single blob size in bytes
	MaxBlobsPerUser int // max number of blobs per user
	QuotaBytes      int // total storage quota per user in bytes
}

// blobLockStripes is how many in-process mutexes the blob write path spreads
// owners over. Same shape and same reasoning as the document store's table
// (svcDocLockStripes): a fixed array rather than a map keyed by a value the
// caller influences, because such a map grows for every owner ever written and
// never shrinks. Two pseudonyms landing on one stripe wait for each other
// needlessly, which costs throughput and cannot cost correctness.
const blobLockStripes = 64

// BlobService manages encrypted blob storage.
type BlobService struct {
	repo       repository.BlobRepository
	masterKey  []byte
	hmacSecret []byte
	config     BlobConfig
	liveCheck  AccountLiveCheck
	// writeLocks serializes the quota decision and the write it authorizes, per
	// owner, within this process. An array of mutexes rather than a pointer to
	// one, so the zero value works and nothing has to be initialized; the
	// service is only ever used through a pointer, so the array is never copied.
	writeLocks [blobLockStripes]sync.Mutex
}

// blobLockStripe maps an owner pseudonym onto one of the write stripes. What
// must never happen is one pseudonym mapping to two stripes, and a pure
// function of the pseudonym cannot.
func blobLockStripe(pseudonym string) uint32 {
	h := fnv.New32a()
	// Hash.Write is documented never to return an error.
	_, _ = h.Write([]byte(pseudonym))
	return h.Sum32() % blobLockStripes
}

// serializePseudonymWrite runs the quota decision and the write that depends on
// it as one section per owner.
//
// Splitting them is the whole bug. GetQuota and Create were separated by
// compression and encryption with no transaction, no SELECT ... FOR UPDATE, no
// advisory lock and no aggregate constraint on objects.blobs, so N concurrent
// uploads each read the pre-write total, each decided they fit, and each landed.
// The document store closed exactly this and this is the same mechanism, not a
// second one: an in-process stripe for the goroutines of one pod, and the
// repository's own cross-process lock when the repository offers one.
//
// The in-process stripe alone orders one process. A deployment running more
// than one replica still needs the repository half, which is why the optional
// interface is consulted rather than assumed: a store that cannot offer
// cross-process exclusion stays usable and simply falls back to the stripe.
func (s *BlobService) serializePseudonymWrite(ctx context.Context, pseudonym string, fn func(context.Context) error) error {
	stripe := &s.writeLocks[blobLockStripe(pseudonym)]
	stripe.Lock()
	defer stripe.Unlock()

	if serializer, ok := s.repo.(SubjectWriteSerializer); ok {
		return serializer.WithSubjectWriteLock(ctx, pseudonym, fn)
	}
	return fn(ctx)
}

// SetLiveCheck makes an upload look again at the account once it has written, to close
// the race with an erasure described on undoIfErased.
func (s *BlobService) SetLiveCheck(check AccountLiveCheck) {
	s.liveCheck = check
}

// NewBlobService creates a new blob service.
func NewBlobService(repo repository.BlobRepository, masterKey, hmacSecret []byte, cfg BlobConfig) *BlobService {
	return &BlobService{repo: repo, masterKey: masterKey, hmacSecret: hmacSecret, config: cfg}
}

// Pseudonym computes the deterministic pseudonym for a user ID.

// blobDataAAD and blobLabelAAD build the additional authenticated data that
// binds a blob's ciphertext to its id and its owner.
//
// The two namespaces are NOT prefix-free. blobDataAAD is "<id>:<pseudonym>" and
// blobLabelAAD is "label:<id>:<pseudonym>", so a blob whose id were literally
// "label:X" would produce the same AAD as the LABEL of blob "X", and the two
// ciphertexts could be exchanged without AES-GCM noticing.
//
// What closes that is the id being a server-generated UUID, which contains no
// colon. That is a real guarantee but it was an incidental one: nothing said so,
// and nothing checked it. These helpers state it and enforce it.
//
// The AAD format itself is deliberately unchanged. A length-prefixed or
// domain-tagged encoding would be the better construction on a blank sheet, and
// adopting one now would make every blob already in the database undecryptable,
// which is a worse outcome than a weakness that cannot currently be reached.
func blobAADSafeID(id string) bool {
	return !strings.Contains(id, ":")
}

// errBlobIDNamespace is returned when a blob id would make the data and label
// AAD namespaces ambiguous.
var errBlobIDNamespace = errors.New("blob: id must not contain ':'")

func blobDataAAD(id, pseudo string) ([]byte, error) {
	if !blobAADSafeID(id) {
		return nil, errBlobIDNamespace
	}
	return []byte(id + ":" + pseudo), nil
}

func blobLabelAAD(id, pseudo string) ([]byte, error) {
	if !blobAADSafeID(id) {
		return nil, errBlobIDNamespace
	}
	return []byte("label:" + id + ":" + pseudo), nil
}

// Pseudonym derives the key a user's blobs are stored under. It is the only
// link between a user id and their objects, and it is one-way: the blobs table
// holds the pseudonym rather than the id, so a reader of that table alone
// cannot enumerate which users hold objects. The ":objects" suffix keeps this
// value distinct from the same user's identity pseudonym, so a leak of one
// table's keys does not join it to the other's.
func (s *BlobService) Pseudonym(userID string) string {
	return vaultcrypto.HMACSign([]byte(userID+":objects"), s.hmacSecret)
}

// refHash computes a deterministic, non-reversible hash of a reference name
// scoped to a pseudonym, suitable for DB lookup without storing plaintext names.
func (s *BlobService) refHash(name, pseudo string) string {
	return vaultcrypto.HMACSign([]byte("ref:"+name+":"+pseudo), s.hmacSecret)
}

// Upload compresses, encrypts, and stores a blob for a user.
func (s *BlobService) Upload(ctx context.Context, userID string, data []byte, label string) (*model.Blob, error) {
	return s.uploadInternal(ctx, userID, data, label, "")
}

// UploadNamed compresses, encrypts, and stores a named blob for a user.
// If a blob with the same name already exists, it is replaced (delete + insert).
func (s *BlobService) UploadNamed(ctx context.Context, userID string, data []byte, name string) (*model.Blob, error) {
	return s.uploadInternal(ctx, userID, data, name, name)
}

// uploadInternal is the shared implementation for Upload and UploadNamed.
func (s *BlobService) uploadInternal(ctx context.Context, userID string, data []byte, label, refName string) (*model.Blob, error) {
	if sizeErr := s.checkBlobSize(len(data)); sizeErr != nil {
		return nil, sizeErr
	}

	pseudo := s.Pseudonym(userID)

	var rh string
	if refName != "" {
		rh = s.refHash(refName, pseudo)
	}

	// Compress (deflate — stdlib, no external deps)
	var compressed bytes.Buffer
	w, err := flate.NewWriter(&compressed, flate.BestCompression)
	if err != nil {
		return nil, fmt.Errorf("blob compress init: %w", err)
	}
	if _, err := w.Write(data); err != nil {
		return nil, fmt.Errorf("blob compress write: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("blob compress close: %w", err)
	}

	// The size the byte quota is charged (compressed size + AES-GCM overhead of
	// a 12-byte nonce and a 16-byte tag). Computed here, decided under the lock.
	estimatedStored := compressed.Len() + 28

	// Compute checksum of original data
	hash := sha256.Sum256(data)
	checksum := "sha256:" + hex.EncodeToString(hash[:])

	// Generate blob ID before encryption so it can be used as AAD
	id, err := vaultcrypto.RandomUUID()
	if err != nil {
		return nil, fmt.Errorf("blob uuid: %w", err)
	}

	// AAD binds ciphertext to this specific blob + owner
	dataAAD, err := blobDataAAD(id, pseudo)
	if err != nil {
		return nil, err
	}

	// Encrypt compressed data
	dataEnc, err := vaultcrypto.Encrypt(compressed.Bytes(), s.masterKey, dataAAD)
	if err != nil {
		return nil, fmt.Errorf("blob encrypt: %w", err)
	}

	// Encrypt label if provided
	var labelEnc []byte
	if label != "" {
		labelAAD, aadErr := blobLabelAAD(id, pseudo)
		if aadErr != nil {
			return nil, aadErr
		}
		labelEnc, err = vaultcrypto.Encrypt([]byte(label), s.masterKey, labelAAD)
		if err != nil {
			return nil, fmt.Errorf("blob label encrypt: %w", err)
		}
	}

	blob := &model.Blob{
		ID:          id,
		PseudonymID: pseudo,
		RefHash:     rh,
		LabelEnc:    labelEnc,
		DataEnc:     dataEnc,
		SizeBytes:   len(data),
		StoredBytes: len(dataEnc),
		Checksum:    checksum,
		CreatedAt:   time.Now(),
	}

	// Load, decide and write as one section per owner. Compression and both
	// encryptions are deliberately behind us: doing them in here would hold the
	// lock, and against Postgres a pooled connection and an open transaction,
	// for the length of an AES-GCM seal while every other writer for this owner
	// queues behind it.
	if err := s.serializePseudonymWrite(ctx, pseudo, func(ctx context.Context) error {
		// The row a named upload would replace is LOADED, not deleted.
		//
		// It used to be deleted before the quota was read, so that a replacement
		// would not be charged twice. The effect was that a replacement the quota
		// then refused had already destroyed the blob it was replacing: an
		// oversized backup came back as "409 quota_exceeded" and the previous
		// backup was gone, with no second copy anywhere and nothing in the
		// response saying so. The discount that delete existed to provide is
		// arithmetic, and arithmetic does not have to happen before the decision
		// it feeds.
		var existing *model.Blob
		if rh != "" {
			var getErr error
			existing, getErr = s.repo.GetByRefAndPseudonym(ctx, rh, pseudo)
			if getErr != nil {
				return fmt.Errorf("blob replace lookup: %w", getErr)
			}
		}

		quota, quotaErr := s.repo.GetQuota(ctx, pseudo)
		if quotaErr != nil {
			return fmt.Errorf("blob quota check: %w", quotaErr)
		}
		// A replacement already holds one slot and one copy of the bytes, so
		// both are discounted before the incoming object is charged. This is
		// what the pre-emptive delete was buying, without the data loss.
		usedCount, usedBytes := quota.UsedCount, quota.UsedBytes
		if existing != nil {
			usedCount--
			usedBytes -= existing.StoredBytes
		}
		if usedCount >= s.config.MaxBlobsPerUser {
			return ErrQuotaExceeded
		}
		if usedBytes+estimatedStored > s.config.QuotaBytes {
			return ErrQuotaExceeded
		}

		// The replaced row goes now, one step before the insert that supersedes
		// it. Everything that can refuse this upload has already run, so the
		// only failure left after this line is the insert, and that one is
		// compensated.
		if rh != "" {
			// Best-effort delete — ignore "not found" (first upload for this name).
			_ = s.repo.DeleteByRefAndPseudonym(ctx, rh, pseudo)
		}

		if createErr := s.repo.Create(ctx, blob); createErr != nil {
			// Under a transactional lock returning the error rolls the delete back, and
			// the transaction is aborted by now so a compensating insert could only fail.
			if _, transactional := s.repo.(SubjectWriteSerializer); !transactional {
				s.restoreReplaced(ctx, existing)
			}
			return fmt.Errorf("blob store: %w", createErr)
		}
		return nil
	}); err != nil {
		// Returned exactly as the section produced it. The handler matches
		// ErrQuotaExceeded against this value to choose a 409, so wrapping it
		// here would change what a rejected caller sees.
		return nil, err
	}

	if err := undoIfErased(ctx, s.liveCheck, userID, "a blob", func(ctx context.Context) error {
		return s.repo.Delete(ctx, blob.ID, pseudo)
	}); err != nil {
		return nil, err
	}

	return blob, nil
}

// restoreReplaced puts back the row a replacement deleted when the replacement
// itself could not be written.
//
// Without it the last remaining window is real: the old blob is gone, the new
// one never landed, and the caller is told only that their upload failed. The
// row is still in memory because the quota discount needed it, so putting it
// back costs one insert.
//
// If that insert fails too the object is genuinely lost, and this is the only
// place that can say so — the caller's error describes the upload, not the
// destruction of what it was replacing.
func (s *BlobService) restoreReplaced(ctx context.Context, existing *model.Blob) {
	if existing == nil {
		return
	}
	if err := s.repo.Create(ctx, existing); err != nil {
		log.Printf("ERROR: blob: FAILED to restore the replaced blob after the replacement write "+
			"failed; the stored object is gone: id=%s pseudonym=%s: %v",
			existing.ID, existing.PseudonymID, err)
	}
}

// Download retrieves, decrypts, and decompresses a blob by ID.
func (s *BlobService) Download(ctx context.Context, userID, blobID string) (data []byte, label string, checksum string, err error) {
	pseudo := s.Pseudonym(userID)
	blob, err := s.repo.GetByIDAndPseudonym(ctx, blobID, pseudo)
	if err != nil {
		return nil, "", "", fmt.Errorf("blob get: %w", err)
	}
	return s.decryptBlob(blob, pseudo)
}

// DownloadNamed retrieves, decrypts, and decompresses a blob by reference name.
func (s *BlobService) DownloadNamed(ctx context.Context, userID, name string) (data []byte, label string, checksum string, err error) {
	pseudo := s.Pseudonym(userID)
	rh := s.refHash(name, pseudo)
	blob, err := s.repo.GetByRefAndPseudonym(ctx, rh, pseudo)
	if err != nil {
		return nil, "", "", fmt.Errorf("blob get by ref: %w", err)
	}
	return s.decryptBlob(blob, pseudo)
}

// decryptBlob decrypts and decompresses a blob retrieved from the repository.
func (s *BlobService) decryptBlob(blob *model.Blob, pseudo string) (data []byte, label string, checksum string, err error) {
	if blob == nil {
		return nil, "", "", nil
	}

	// Decrypt (AAD must match what was used during encryption)
	dataAAD, err := blobDataAAD(blob.ID, pseudo)
	if err != nil {
		return nil, "", "", err
	}
	compressed, err := vaultcrypto.Decrypt(blob.DataEnc, s.masterKey, dataAAD)
	if err != nil {
		return nil, "", "", fmt.Errorf("blob decrypt: %w", err)
	}
	// The compressed plaintext is the user's blob. It is ours, it does not
	// escape this function, and the decompressor is finished with it by the time
	// this runs (AR-25, ASVS V8.3.2).
	defer config.ZeroBytes(compressed)

	// Decompress with size limit to prevent decompression bombs.
	// 10 MB is generous for user blobs but prevents unbounded memory use.
	const maxDecompressedSize = 10 * 1024 * 1024 // 10 MB
	r := flate.NewReader(bytes.NewReader(compressed))
	decompressed, err := io.ReadAll(io.LimitReader(r, maxDecompressedSize+1))
	r.Close() // #nosec G104 -- decompressor close after data fully read
	if err == nil && len(decompressed) > maxDecompressedSize {
		return nil, "", "", fmt.Errorf("blob decompress: exceeds maximum decompressed size (%d bytes)", maxDecompressedSize)
	}
	if err != nil {
		return nil, "", "", fmt.Errorf("blob decompress: %w", err)
	}

	// Decrypt label
	if len(blob.LabelEnc) > 0 {
		labelAAD, aadErr := blobLabelAAD(blob.ID, pseudo)
		if aadErr != nil {
			return nil, "", "", aadErr
		}
		labelBytes, err := vaultcrypto.Decrypt(blob.LabelEnc, s.masterKey, labelAAD)
		if err != nil {
			return nil, "", "", fmt.Errorf("blob label decrypt: %w", err)
		}
		// string() copies, so the label survives the wipe.
		label = string(labelBytes)
		config.ZeroBytes(labelBytes)
	}

	return decompressed, label, blob.Checksum, nil
}

// List returns blob metadata for a user.
func (s *BlobService) List(ctx context.Context, userID string) ([]*BlobMeta, *BlobQuotaInfo, error) {
	pseudo := s.Pseudonym(userID)

	blobs, err := s.repo.ListByPseudonym(ctx, pseudo)
	if err != nil {
		return nil, nil, fmt.Errorf("blob list: %w", err)
	}

	quota, err := s.repo.GetQuota(ctx, pseudo)
	if err != nil {
		return nil, nil, fmt.Errorf("blob quota: %w", err)
	}

	metas := make([]*BlobMeta, 0, len(blobs))
	for _, b := range blobs {
		meta := &BlobMeta{
			ID:          b.ID,
			Named:       b.RefHash != "",
			SizeBytes:   b.SizeBytes,
			StoredBytes: b.StoredBytes,
			Checksum:    b.Checksum,
			CreatedAt:   b.CreatedAt,
		}
		// Decrypt label for listing
		if len(b.LabelEnc) > 0 {
			labelAAD, aadErr := blobLabelAAD(b.ID, pseudo)
			if aadErr != nil {
				continue
			}
			labelBytes, err := vaultcrypto.Decrypt(b.LabelEnc, s.masterKey, labelAAD)
			if err == nil {
				meta.Label = string(labelBytes)
				// Wiped here rather than deferred: this runs once per blob in
				// the listing, and a defer would hold every label until the
				// whole list is built.
				config.ZeroBytes(labelBytes)
			}
		}
		metas = append(metas, meta)
	}

	quotaInfo := &BlobQuotaInfo{
		UsedBytes: quota.UsedBytes,
		MaxBytes:  s.config.QuotaBytes,
		UsedCount: quota.UsedCount,
		MaxCount:  s.config.MaxBlobsPerUser,
	}

	return metas, quotaInfo, nil
}

// Delete removes a blob by ID for a user.
func (s *BlobService) Delete(ctx context.Context, userID, blobID string) error {
	err := s.repo.Delete(ctx, blobID, s.Pseudonym(userID))
	if err != nil && err.Error() == "blob not found" {
		return ErrBlobNotFound
	}
	return err
}

// DeleteNamed removes a blob by reference name for a user.
func (s *BlobService) DeleteNamed(ctx context.Context, userID, name string) error {
	pseudo := s.Pseudonym(userID)
	rh := s.refHash(name, pseudo)
	err := s.repo.DeleteByRefAndPseudonym(ctx, rh, pseudo)
	if err != nil && err.Error() == "blob not found" {
		return ErrBlobNotFound
	}
	return err
}

// BlobMeta is the decrypted metadata returned to clients.
type BlobMeta struct {
	ID          string    `json:"id"`
	Label       string    `json:"label,omitempty"`
	Named       bool      `json:"named"`
	SizeBytes   int       `json:"size_bytes"`
	StoredBytes int       `json:"stored_bytes"`
	Checksum    string    `json:"checksum"`
	CreatedAt   time.Time `json:"created_at"`
}

// BlobQuotaInfo summarizes quota usage.
type BlobQuotaInfo struct {
	UsedBytes int `json:"used_bytes"`
	MaxBytes  int `json:"max_bytes"`
	UsedCount int `json:"used_count"`
	MaxCount  int `json:"max_count"`
}

// checkBlobSize refuses a plaintext outside the configured bounds before any
// work is done on it. The bounds are on the plaintext, not the stored size: the
// stored size is only known after compression, and the quota charges that one.
// A MinBlobSize of zero means no lower bound.
func (s *BlobService) checkBlobSize(n int) error {
	if s.config.MinBlobSize > 0 && n < s.config.MinBlobSize {
		return ErrBlobTooSmall
	}
	if n > s.config.MaxBlobSize {
		return ErrBlobTooLarge
	}
	return nil
}
