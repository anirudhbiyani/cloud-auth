package state

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
)

func TestMissingBucketIsNotAnEmptyStore(t *testing.T) {
	if isS3NotFound(&smithy.GenericAPIError{Code: "NoSuchBucket"}) {
		t.Error("NoSuchBucket read as an empty store")
	}
	if !isS3NotFound(&smithy.GenericAPIError{Code: "NoSuchKey"}) {
		t.Error("NoSuchKey must still mean empty")
	}
}

// fakeS3 holds one object and enforces the conditional-write headers the store relies on.
type fakeS3 struct {
	body, etag string
	getErr     error
}

func (f *fakeS3) GetObject(context.Context, *s3.GetObjectInput, ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	if f.etag == "" {
		return nil, &smithy.GenericAPIError{Code: "NoSuchKey"}
	}
	return &s3.GetObjectOutput{Body: io.NopCloser(strings.NewReader(f.body)), ETag: aws.String(f.etag)}, nil
}

func (f *fakeS3) PutObject(_ context.Context, in *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	if (in.IfNoneMatch != nil && f.etag != "") || (in.IfMatch != nil && *in.IfMatch != f.etag) {
		return nil, &smithy.GenericAPIError{Code: "PreconditionFailed"}
	}
	raw, _ := io.ReadAll(in.Body)
	f.body, f.etag = string(raw), f.etag+"v"
	return &s3.PutObjectOutput{}, nil
}

func TestS3ObjectsConditionalReadWrite(t *testing.T) {
	ctx := context.Background()
	f := &fakeS3{}
	o := NewS3ObjectsWithAPI(f, "bucket", "key.json")
	if o.Describe() != "s3://bucket/key.json" {
		t.Errorf("Describe = %q", o.Describe())
	}

	if _, _, err := o.Get(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get on an absent key = %v, want ErrNotFound", err)
	}
	if err := o.Put(ctx, []byte("one"), ""); err != nil {
		t.Fatalf("first Put: %v", err)
	}
	// A second create must lose: someone else wrote first.
	if err := o.Put(ctx, []byte("clobber"), ""); !errors.Is(err, ErrPreconditionFailed) {
		t.Errorf("create over an existing object = %v, want ErrPreconditionFailed", err)
	}
	data, etag, err := o.Get(ctx)
	if err != nil || string(data) != "one" {
		t.Fatalf("Get = %q, %v", data, err)
	}
	if err := o.Put(ctx, []byte("two"), etag); err != nil {
		t.Fatalf("update with the current version: %v", err)
	}
	if err := o.Put(ctx, []byte("stale"), etag); !errors.Is(err, ErrPreconditionFailed) {
		t.Errorf("update with a stale version = %v, want ErrPreconditionFailed", err)
	}

	// A missing bucket and an access error are failures, never "empty".
	for _, e := range []error{&smithy.GenericAPIError{Code: "NoSuchBucket"}, &smithy.GenericAPIError{Code: "AccessDenied"}} {
		f.getErr = e
		if _, _, err := o.Get(ctx); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("Get with %v = %v, want a real error", e, err)
		}
	}
}
