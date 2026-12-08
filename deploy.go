package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/certimate-go/certimate/pkg/plugin"
)

type accessConfig struct {
	ServerURL                string `json:"serverUrl"`
	APIKey                   string `json:"apiKey"`
	AllowInsecureConnections bool   `json:"allowInsecureConnections"`
}
type deployConfig struct {
	CertificateName string `json:"certificateName"`
}
type command struct {
	Name        string `json:"cmd"`
	APIKey      string `json:"apikey"`
	Certificate string `json:"cert,omitempty"`
	Data        string `json:"data,omitempty"`
	Replace     *int   `json:"replace,omitempty"`
}
type result struct {
	Status       string `json:"status"`
	Certificates []struct {
		Name string `json:"name"`
	} `json:"cert"`
}

func deploy(ctx context.Context, client *http.Client, endpoint *url.URL, credentials accessConfig, options deployConfig, cert tls.Certificate, payload plugin.DeployPayload, _ *slog.Logger) error {
	if credentials.APIKey == "" {
		return errors.New("LoadMaster API key is required")
	}
	name := strings.TrimSpace(options.CertificateName)
	if name == "" {
		name = cert.Leaf.Subject.CommonName
		if name == "" && len(cert.Leaf.DNSNames) > 0 {
			name = cert.Leaf.DNSNames[0]
		}
		name = strings.TrimPrefix(name, "*.")
	}
	if name == "" || strings.ContainsAny(name, "*\r\n") {
		return errors.New("valid certificate name is required")
	}

	address := endpoint.JoinPath("accessv2").String()
	list, err := call(ctx, client, address, command{Name: "listcert", APIKey: credentials.APIKey})
	if err != nil {
		return err
	}

	replace := 0
	for _, item := range list.Certificates {
		if item.Name == name {
			replace = 1
			break
		}
	}
	fullPEM := strings.TrimSpace(payload.CertificatePEM) + "\n" + strings.TrimSpace(payload.PrivateKeyPEM) + "\n"
	_, err = call(ctx, client, address, command{
		Name: "addcert", APIKey: credentials.APIKey, Certificate: name, Replace: &replace,
		Data: base64.StdEncoding.EncodeToString([]byte(fullPEM)),
	})
	return err
}

func call(ctx context.Context, client *http.Client, address string, cmd command) (result, error) {
	var res result
	body, err := json.Marshal(cmd)
	if err != nil {
		return res, fmt.Errorf("encode LoadMaster %s request: %w", cmd.Name, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(body))
	if err != nil {
		return res, fmt.Errorf("create LoadMaster %s request: %w", cmd.Name, err)
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := client.Do(req)
	if err != nil {
		return res, fmt.Errorf("call LoadMaster %s: %w", cmd.Name, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return res, fmt.Errorf("LoadMaster %s rejected (HTTP %d)", cmd.Name, response.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&res); err != nil {
		return res, fmt.Errorf("invalid LoadMaster %s response", cmd.Name)
	}
	if res.Status != "ok" {
		return res, fmt.Errorf("LoadMaster %s failed", cmd.Name)
	}
	return res, nil
}
