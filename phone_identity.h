#ifndef SYMBIAN_SYNC_PHONE_IDENTITY_H_
#define SYMBIAN_SYNC_PHONE_IDENTITY_H_

#include <string>

#include <mbedtls/oid.h>
#include <mbedtls/pk.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/psa_util.h>
#include <mbedtls/x509_crt.h>

#include "absl/status/statusor.h"
#include "proto/deviceid.h"

namespace direct {

struct Identity {
  std::string certificate;
  std::string key;

  std::string Encode() const { return certificate + key; }
  static absl::StatusOr<Identity> Decode(const std::string& data) {
    auto split = data.find("-----BEGIN EC PRIVATE KEY-----");
    if (!data.starts_with("-----BEGIN CERTIFICATE-----") ||
        split == std::string::npos ||
        data.find("-----BEGIN ", split + 1) != std::string::npos)
      return absl::DataLossError("Incomplete phone identity");
    return Identity{data.substr(0, split), data.substr(split)};
  }
};

inline absl::Status IdentityError(int error) {
  return absl::InternalError("Phone identity error " + std::to_string(error));
}

// Run on a worker after StartCrypto has checked the SDK entropy provider.
// Check the serialized key and certificate before offering the ID to pair.
inline absl::StatusOr<std::string> CheckIdentity(const Identity& id) {
  mbedtls_x509_crt crt;
  mbedtls_pk_context pk;
  mbedtls_x509_crt_init(&crt);
  mbedtls_pk_init(&pk);
  int rc = mbedtls_x509_crt_parse(&crt,
      reinterpret_cast<const unsigned char*>(id.certificate.c_str()), id.certificate.size()+1);
  if (!rc) rc = mbedtls_pk_parse_key(&pk,
      reinterpret_cast<const unsigned char*>(id.key.c_str()), id.key.size()+1,
      nullptr, 0, mbedtls_psa_get_random, MBEDTLS_PSA_RANDOM_STATE);
  if (!rc) rc = mbedtls_pk_check_pair(&crt.pk, &pk, mbedtls_psa_get_random,
                                      MBEDTLS_PSA_RANDOM_STATE);
  std::string device;
  if (!rc && !crt.next)
    device = bep::DeviceIdFromDer(std::string(reinterpret_cast<char*>(crt.raw.p), crt.raw.len));
  mbedtls_x509_crt_free(&crt);
  mbedtls_pk_free(&pk);
  if (rc || device.empty()) return IdentityError(rc);
  return device;
}

inline absl::StatusOr<Identity> GenerateIdentity() {
  struct Keys {
    mbedtls_pk_context pk;
    mbedtls_x509write_cert crt;
    unsigned char pem[2048]{};
    Keys() { mbedtls_pk_init(&pk); mbedtls_x509write_crt_init(&crt); }
    ~Keys() {
      mbedtls_platform_zeroize(pem, sizeof(pem));
      mbedtls_x509write_crt_free(&crt);
      mbedtls_pk_free(&pk);
    }
  } keys;
  auto* pk = &keys.pk;
  auto* cert = &keys.crt;
  int rc = mbedtls_pk_setup(pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
  if (rc) return IdentityError(rc);
  rc = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(*pk),
                           mbedtls_psa_get_random, MBEDTLS_PSA_RANDOM_STATE);
  if (rc) return IdentityError(rc);
  mbedtls_x509write_crt_set_version(cert, MBEDTLS_X509_CRT_VERSION_3);
  mbedtls_x509write_crt_set_md_alg(cert, MBEDTLS_MD_SHA256);
  mbedtls_x509write_crt_set_subject_key(cert, pk);
  mbedtls_x509write_crt_set_issuer_key(cert, pk);
  const char* name = "O=Syncthing,OU=Symbian,CN=syncthing";
  unsigned char serial[16];
  rc = mbedtls_psa_get_random(MBEDTLS_PSA_RANDOM_STATE, serial, sizeof(serial));
  if (rc) return IdentityError(rc);
  serial[0] = (serial[0] & 0x7f) | 1;
  // SubjectAltName, a single dNSName "syncthing".
  constexpr unsigned char san[] = {0x30,11,0x82,9,'s','y','n','c','t','h','i','n','g'};
  if ((rc = mbedtls_x509write_crt_set_serial_raw(cert, serial, sizeof(serial))) ||
      (rc = mbedtls_x509write_crt_set_subject_name(cert, name)) ||
      (rc = mbedtls_x509write_crt_set_issuer_name(cert, name)) ||
      (rc = mbedtls_x509write_crt_set_validity(cert, "20200101000000", "20491231235959")) ||
      (rc = mbedtls_x509write_crt_set_extension(cert, MBEDTLS_OID_SUBJECT_ALT_NAME,
             MBEDTLS_OID_SIZE(MBEDTLS_OID_SUBJECT_ALT_NAME), 0, san, sizeof(san))) ||
      (rc = mbedtls_x509write_crt_pem(cert, keys.pem, sizeof(keys.pem),
                                      mbedtls_psa_get_random, MBEDTLS_PSA_RANDOM_STATE)))
    return IdentityError(rc);
  Identity id;
  id.certificate = reinterpret_cast<char*>(keys.pem);
  rc = mbedtls_pk_write_key_pem(pk, keys.pem, sizeof(keys.pem));
  if (rc) return IdentityError(rc);
  id.key = reinterpret_cast<char*>(keys.pem);
  return id;
}
}  // namespace direct
#endif
