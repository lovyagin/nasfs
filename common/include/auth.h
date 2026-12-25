/**
 * @file auth.h
 * @brief Helpers for NASFS authentication payloads and hex keys.
 */

#ifndef NASFS_AUTH_H
#define NASFS_AUTH_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define NASFS_AUTH_METHOD_PASSWORD "password"
#define NASFS_AUTH_METHOD_PUBLICKEY "publickey"
#define NASFS_AUTH_METHOD_PASSWORD_KEY "password+key"
#define NASFS_AUTH_METHOD_MAX (sizeof(NASFS_AUTH_METHOD_PASSWORD_KEY) - 1)
#define NASFS_AUTH_USERNAME_MAX 255

int nasfs_auth_requires_password(const char* method);
int nasfs_auth_requires_publickey(const char* method);
int nasfs_auth_methods_valid(const char* methods);
#define NASFS_AUTH_DEFAULT_SIG_ALGORITHM "ML-DSA-65"
#define NASFS_AUTH_ALGORITHM_MAX 127
#define NASFS_AUTH_PUBLIC_KEY_MAX 4096
#define NASFS_AUTH_SECRET_KEY_MAX 4999

int nasfs_auth_keys_fit(const char* algorithm, size_t public_len,
                        size_t secret_len);
/* Return 1 for a complete line, 0 for EOF or I/O error, -1 for invalid data.
   Invalid lines are consumed in full. The newline is omitted. */
int nasfs_auth_read_line(FILE* file, char* line, size_t capacity);

typedef struct {
  char* method;
  char* username;
  uint8_t* pake_proof;
  size_t pake_proof_len;
  char* sig_algorithm;
  uint8_t* public_key;
  size_t public_key_len;
  uint8_t* signature;
  size_t signature_len;
} nasfs_auth_payload_t;

uint8_t* nasfs_auth_pack(const nasfs_auth_payload_t* auth, size_t* out_size);
int nasfs_auth_unpack(const uint8_t* payload, size_t payload_len,
                      nasfs_auth_payload_t* auth);
void nasfs_auth_payload_free(nasfs_auth_payload_t* auth);

char* nasfs_hex_encode(const uint8_t* data, size_t data_len);
uint8_t* nasfs_hex_decode(const char* hex, size_t* out_len);

uint8_t* nasfs_auth_build_message(const char* method, const char* username,
                                  const uint8_t* shared_secret,
                                  size_t shared_secret_len, size_t* out_len);

#endif /* NASFS_AUTH_H */
