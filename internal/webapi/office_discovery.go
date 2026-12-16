package webapi

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

func readOfficeJSON(r *http.Request, target any) error {
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("unexpected trailing JSON")
	}
	return nil
}

func (office *EuroOffice) getDiscovery(ctx context.Context) (officeDiscovery, error) {
	office.mu.Lock()
	cached := office.discovery
	office.mu.Unlock()
	if time.Now().Before(cached.expires) {
		return cached, nil
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, office.internal.String()+"/hosting/discovery", nil)
	if err != nil {
		return officeDiscovery{}, err
	}
	response, err := office.client.Do(request)
	if err != nil {
		return officeDiscovery{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return officeDiscovery{}, errors.New("Euro-Office discovery is not available")
	}
	discovery, err := parseOfficeDiscovery(response.Body)
	if err != nil {
		return officeDiscovery{}, err
	}
	discovery.expires = time.Now().Add(5 * time.Minute)
	office.mu.Lock()
	office.discovery = discovery
	office.mu.Unlock()
	return discovery, nil
}

func parseOfficeDiscovery(reader io.Reader) (officeDiscovery, error) {
	var payload struct {
		XMLName xml.Name `xml:"wopi-discovery"`
		Proof   struct {
			Modulus     string `xml:"modulus,attr"`
			Exponent    string `xml:"exponent,attr"`
			OldModulus  string `xml:"oldmodulus,attr"`
			OldExponent string `xml:"oldexponent,attr"`
		} `xml:"proof-key"`
		Zones []struct {
			Apps []struct {
				Actions []struct {
					Name      string `xml:"name,attr"`
					Extension string `xml:"ext,attr"`
					URL       string `xml:"urlsrc,attr"`
				} `xml:"action"`
			} `xml:"app"`
		} `xml:"net-zone"`
	}
	if err := xml.NewDecoder(io.LimitReader(reader, 2<<20)).Decode(&payload); err != nil {
		return officeDiscovery{}, err
	}
	public := officeProofKey(payload.Proof.Modulus, payload.Proof.Exponent)
	if public == nil {
		return officeDiscovery{}, errors.New("Euro-Office discovery did not provide a valid WOPI proof key")
	}
	discovery := officeDiscovery{actions: make(map[string]string), proof: public,
		oldProof: officeProofKey(payload.Proof.OldModulus, payload.Proof.OldExponent)}
	for _, zone := range payload.Zones {
		for _, app := range zone.Apps {
			for _, action := range app.Actions {
				if action.Name != "view" && action.Name != "edit" || !officeViewableFormat(action.Extension) {
					continue
				}
				// The browser uses our configured HTTPS origin. Discovery may see
				// the document server's private HTTP hostname behind the proxy.
				base, _, _ := strings.Cut(action.URL, "?")
				parsed, err := url.Parse(base)
				if err != nil || !strings.HasPrefix(parsed.Path, "/hosting/wopi/") || path.Clean(parsed.Path) != parsed.Path {
					continue
				}
				key := action.Name + ":" + action.Extension
				if _, ok := discovery.actions[key]; !ok {
					discovery.actions[key] = parsed.Path
					if action.Name == "view" {
						discovery.extensions = append(discovery.extensions, action.Extension)
					}
				}
			}
		}
	}
	if len(discovery.extensions) == 0 {
		return officeDiscovery{}, errors.New("Euro-Office discovery does not advertise any Office viewers")
	}
	slices.Sort(discovery.extensions)
	return discovery, nil
}

func officeViewableFormat(extension string) bool {
	if officeWritableFormat(extension) {
		return true
	}
	switch extension {
	case "doc", "xls", "ppt", "rtf", "docm", "xlsm", "pptm", "xlsb", "pps", "ppsx":
		return true
	}
	return false
}

func officeProofKey(modulus, exponent string) *rsa.PublicKey {
	m, err := base64.StdEncoding.DecodeString(modulus)
	e, exponentErr := base64.StdEncoding.DecodeString(exponent)
	if err != nil || exponentErr != nil || len(m) < 128 || len(m) > 1024 || len(e) == 0 || len(e) > 4 {
		return nil
	}
	power := new(big.Int).SetBytes(e).Int64()
	if power < 3 || power > 1<<31-1 || power%2 == 0 {
		return nil
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(m), E: int(power)}
}

func (office *EuroOffice) validProof(r *http.Request, accessToken string, current, previous *rsa.PublicKey) bool {
	timestamp, err := strconv.ParseInt(r.Header.Get("X-WOPI-TimeStamp"), 10, 64)
	const epoch = 621355968000000000
	const ticksPerSecond = 10000000
	now := time.Now().Unix()*ticksPerSecond + epoch
	if err != nil || timestamp < now-1200*ticksPerSecond || timestamp > now+1200*ticksPerSecond {
		return false
	}
	address := strings.ToUpper(office.storage.String() + r.URL.RequestURI())
	var proof bytes.Buffer
	for _, field := range []string{accessToken, address} {
		proof.Write(binary.BigEndian.AppendUint32(nil, uint32(len(field))))
		proof.WriteString(field)
	}
	proof.Write(binary.BigEndian.AppendUint32(nil, 8))
	proof.Write(binary.BigEndian.AppendUint64(nil, uint64(timestamp)))
	digest := sha256.Sum256(proof.Bytes())
	check := func(key *rsa.PublicKey, header string) bool {
		signature, err := base64.StdEncoding.DecodeString(r.Header.Get(header))
		return key != nil && err == nil && rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature) == nil
	}
	return check(current, "X-WOPI-Proof") || check(current, "X-WOPI-ProofOld") || check(previous, "X-WOPI-Proof")
}
