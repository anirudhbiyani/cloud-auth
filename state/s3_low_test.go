package state

import (
	"testing"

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
