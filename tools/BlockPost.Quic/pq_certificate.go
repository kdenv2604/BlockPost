// Copyright 2026 the RU-SAR contributors.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
)

func generateCarrierCertificate(args []string) error {
	if len(args) != 3 {
		return errInvalidInnerCertificate
	}
	name, certPath, keyPath := args[0], args[1], args[2]
	if (!validServerName(name) && net.ParseIP(name) == nil) || !filepath.IsAbs(certPath) ||
		!filepath.IsAbs(keyPath) || filepath.Clean(certPath) == filepath.Clean(keyPath) {
		return errInvalidInnerCertificate
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return err
	}
	cert, err := selfSignedPQCertificate(name, key, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	defer clear(der)
	if err := writeCarrierPEM(keyPath, 0600, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		return err
	}
	if err := writeCarrierPEM(certPath, 0644, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}); err != nil {
		_ = os.Remove(keyPath)
		return err
	}
	return nil
}

func writeCarrierPEM(path string, permissions os.FileMode, contents *pem.Block) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, permissions)
	if err != nil {
		return err
	}
	err = pem.Encode(file, contents)
	closeErr := file.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}
