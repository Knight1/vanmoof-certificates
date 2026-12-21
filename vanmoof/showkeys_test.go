package vanmoof

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// Failing to pick bikes (here: no answer to -bikes ask) is an error, not just a message
func TestShowKeysReportsSelectionError(t *testing.T) {
	setHome(t)
	t.Setenv("VANMOOF_PASSWORD", leakPassword)
	fakeVanMoof(t)
	setStdin(t, "")

	var err error
	captureStdout(t, func() { err = ShowKeys(leakEmail, ShowKeysStatic, Options{BikeFilter: "ask", NoCache: true}) })
	if err == nil || !strings.Contains(err.Error(), "failed to select bikes") {
		t.Errorf("err = %v, want failed to select bikes", err)
	}
}

// Both -bikes ask prompts of -show-keys all can be answered from piped input
func TestShowKeysAllAskWithPipedInput(t *testing.T) {
	setHome(t)
	t.Setenv("VANMOOF_PASSWORD", leakPassword)
	fakeVanMoof(t)
	setStdin(t, "1\n1\n")

	var err error
	out := captureStdout(t, func() { err = ShowKeys(leakEmail, ShowKeysAll, Options{BikeFilter: "ask", NoCache: true}) })
	if err != nil || !strings.Contains(out, "bleSecret: ") || !strings.Contains(out, "Certificate valid: ") {
		t.Errorf("err = %v, output:\n%s", err, out)
	}
}

// A failed optional lookup is shown even without -debug, and the rest still works
func TestShowKeysWarnsAboutFailedLookups(t *testing.T) {
	setHome(t)
	t.Setenv("VANMOOF_PASSWORD", leakPassword)
	fakeVanMoof(t)
	api := http.DefaultTransport
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		for _, p := range []string{"/v8/getBikeSharingInvitations", "/external/riders/", "/v8/getBikeMessages/"} {
			if strings.HasPrefix(r.URL.Path, p) {
				return &http.Response{StatusCode: http.StatusInternalServerError, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"error":"down"}`)), Request: r}, nil
			}
		}
		return api.RoundTrip(r)
	})

	var err error
	out := captureStdout(t, func() { err = ShowKeys(leakEmail, ShowKeysAll, Options{BikeFilter: "all", NoCache: true}) })
	for _, want := range []string{
		"WARNING: Couldn't check for pending bike sharing invitations: HTTP 500",
		"bikeMessage: couldn't check (HTTP 500",
		"WARNING: Couldn't look up your bikes in VanMoof's vehicle registry, which lists the S6s and the bikes shared with you: HTTP 500",
		"Certificate valid: " + leakSA5Frame,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if err != nil {
		t.Errorf("err = %v, but the owned bike's certificate worked", err)
	}
}

// printStaticKeys picks the bikes as -bikes says, tells when no message waits for a bike
// without a key yet, and in debug output calls a BLE profile it doesn't know unknown
func TestPrintStaticKeys(t *testing.T) {
	respondWith(t, func(r *http.Request) (*http.Response, error) { return httpResponse(r, http.StatusOK, `[]`), nil })
	details := []BikeDetail{detail(1, "ELECTRIFIED_2030", ""), detail(2, "ELECTRIFIED_2021", "")}
	details[1].FrameNumber, details[1].FrameShape = "LKY0000002", "S"
	var account savedAccount
	out := captureStdout(t, func() { printStaticKeys(details, leakAuthToken, &account, Options{BikeFilter: "all", Debug: true}) })
	for _, want := range []string{"bikeMessage: none waiting", "model: ELECTRIFIED_2030\n", "[DEBUG] bleProfile: ELECTRIFIED_2030 (unknown)",
		"model: S3 (Find My)\n", "[DEBUG] bleProfile: ELECTRIFIED_2021 (S3, Find My)"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if b := savedBikeOf(account, details[1].FrameNumber); b == nil || b.Model != "S3" {
		t.Errorf("saved bike %+v, want model S3", b)
	}

	if out := captureStdout(t, func() { printStaticKeys(details, leakAuthToken, &account, Options{BikeFilter: "3"}) }); out != "No bikes selected\n" {
		t.Errorf("output %q when picking a bike the account doesn't have", out)
	}
}

func detail(id int, profile, key string) BikeDetail {
	d := BikeDetail{BikeID: id, BleProfile: profile}
	d.Key.EncryptionKey = key
	return d
}

func TestFilterKeyBikes(t *testing.T) {
	details := []BikeDetail{
		detail(1, "ELECTRIFIED_2021", "00112233445566778899aabbccddeeff"),
		detail(2, "ELECTRIFIED_2021", ""), // no key yet, still a candidate (for the getBikeMessages check)
		detail(3, "ELECTRIFIED_2023_TRACK_1", "ffeeddccbbaa99887766554433221100"),
		detail(4, "ELECTRIFIED_2022", "00112233445566778899aabbccddeeff"), // cert-only (SA5), excluded
		detail(5, "ELECTRIFIED_2025", ""),                                 // cert-only (S6), excluded
	}

	got := filterKeyBikes(details)
	if len(got) != 3 || got[0].BikeID != 1 || got[1].BikeID != 2 || got[2].BikeID != 3 {
		t.Errorf("filterKeyBikes: got %+v, want bikes 1, 2 and 3", got)
	}
}

func TestIsCertOnlyProfile(t *testing.T) {
	certProfiles := []string{"ELECTRIFIED_2022", "ELECTRIFIED_2025"}
	for _, p := range certProfiles {
		if !isCertOnlyProfile(p) {
			t.Errorf("isCertOnlyProfile(%q) = false, want true", p)
		}
	}

	// Every pre-S5 generation is a static-key bike, not just the handful of profiles
	// seen so far: isCertOnlyProfile must only ever exclude S5/A5 and S6.
	staticProfiles := []string{"ELECTRIFIED_2016", "ELECTRIFIED_2017", "ELECTRIFIED_2018", "ELECTRIFIED_2019", "ELECTRIFIED_2020", "ELECTRIFIED_2021", "ELECTRIFIED_2023_TRACK_1", "SMARTBIKE_2016", "SMARTBIKE_2018", ""}
	for _, p := range staticProfiles {
		if isCertOnlyProfile(p) {
			t.Errorf("isCertOnlyProfile(%q) = true, want false", p)
		}
	}
}

// The older bikes as getCustomerData returns them: an S3's key has an ID, which is shown
// and saved, also for a key saved without it before, and an S2's has none
func TestOlderBikes(t *testing.T) {
	const s3Key, s2Key = "00112233445566778899aabbccddeeff", "ffeeddccbbaa99887766554433221100"
	respondWith(t, func(r *http.Request) (*http.Response, error) {
		return httpResponse(r, http.StatusOK, `{"data":{"uuid":"`+leakUUID+`","bikes":[],"bikeDetails":[`+
			`{"id":1,"name":"Three","frameNumber":"ASY0000000","frameSerial":null,"mainEcuSerial":null,"macAddress":"00:11:22:33:44:55",`+
			`"bleProfile":"ELECTRIFIED_2020","bleVersion":null,"frameShape":"S","controller":"2020 S","messagesViaBLE":"BLEv2",`+
			`"key":{"encryptionKey":"`+s3Key+`","passcode":"001122334455","userKeyId":3}},`+
			`{"id":2,"name":"Two","frameNumber":"AST0000000","frameSerial":null,"mainEcuSerial":null,"macAddress":"00:11:22:33:44:66",`+
			`"bleProfile":"ELECTRIFIED_2018","bleVersion":null,"frameShape":"S","controller":"2017 S","messagesViaBLE":"BLEv1",`+
			`"key":{"encryptionKey":"`+s2Key+`","passcode":"ffeeddccbbaa"}}]}}`), nil
	})
	data, err := fetchCustomerData(leakAuthToken, false)
	if err != nil {
		t.Fatal(err)
	}
	details := data.Data.BikeDetails

	account := savedAccount{Bikes: []savedBike{{FrameNumber: "ASY0000000", BLEKey: s3Key}}}
	account.setBLEKeys(details)
	s3, s2 := savedBikeOf(account, "ASY0000000"), savedBikeOf(account, "AST0000000")
	if s3 == nil || s3.Model != "S3" || s3.BLEKey != s3Key || s3.UserKeyID == nil || *s3.UserKeyID != 3 || s3.Updated.IsZero() {
		t.Errorf("saved S3 %+v", s3)
	}
	if s2 == nil || s2.Model != "S2" || s2.BLEKey != s2Key || s2.UserKeyID != nil {
		t.Errorf("saved S2 %+v", s2)
	}

	// The same keys again change nothing
	updated := s3.Updated
	data, err = fetchCustomerData(leakAuthToken, false)
	if err != nil {
		t.Fatal(err)
	}
	account.setBLEKeys(data.Data.BikeDetails)
	if s3 := savedBikeOf(account, "ASY0000000"); !s3.Updated.Equal(updated) {
		t.Error("the unchanged key of the S3 was saved as updated")
	}

	for filter, want := range map[string]string{
		"ASY0000000": "bikeName: Three\nframeNumber: ASY0000000\nmacAddress: 00:11:22:33:44:55\nmodel: S3 (no Find My)\nbleSecret: " + s3Key + "\nuserKeyId: 3\n\n",
		"AST0000000": "bikeName: Two\nframeNumber: AST0000000\nmacAddress: 00:11:22:33:44:66\nmodel: S2 (no Find My)\nbleSecret: " + s2Key + "\n\n",
	} {
		var err error
		out := captureStdout(t, func() { err = printStaticKeys(details, leakAuthToken, &account, Options{BikeFilter: filter}) })
		if err != nil || out != want {
			t.Errorf("-bikes %s: err = %v, output:\n%s\nwant:\n%s", filter, err, out, want)
		}
	}
}
