package azure

import "testing"

func TestNextPageStaysOnTheSameHost(t *testing.T) {
	const cur = "https://graph.microsoft.com/v1.0/applications"
	if _, err := nextPage(cur, "https://evil.example/v1.0/applications?$skiptoken=x", 1); err == nil {
		t.Error("a nextLink to another host was accepted")
	}
	if next, err := nextPage(cur, cur+"?$skiptoken=x", 1); err != nil || next == "" {
		t.Errorf("same-host nextLink refused: %v", err)
	}
	if _, err := nextPage(cur, cur+"?$skiptoken=x", maxPages); err == nil {
		t.Error("paging has no cap")
	}
}
