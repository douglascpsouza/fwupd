/*
 * Copyright 2025 Richard Hughes <richard@hughsie.com>
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#include "config.h"

#include <fwupdplugin.h>

#include "fu-pefile-struct.h"

/* a DER-encoded PKCS#7 "certs-only" bundle containing a single self-signed
 * certificate with the subject "O=fwupd,CN=fwupd self test" */
static const gchar *pkcs7_base64 =
    "MIIB2AYJKoZIhvcNAQcCoIIByTCCAcUCAQExADALBgkqhkiG9w0BBwGgggGtMIIBqTCCAU+gAwIB"
    "AgIUOQhiAg/jDGylZNsIa/pOrbR5bGIwCgYIKoZIzj0EAwIwKjEOMAwGA1UECgwFZnd1cGQxGDAW"
    "BgNVBAMMD2Z3dXBkIHNlbGYgdGVzdDAeFw0yNjEwMDgxMDI2NTVaFw0zNjEwMDUxMDI2NTVaMCox"
    "DjAMBgNVBAoMBWZ3dXBkMRgwFgYDVQQDDA9md3VwZCBzZWxmIHRlc3QwWTATBgcqhkjOPQIBBggq"
    "hkjOPQMBBwNCAAQmSifCEFzH0NiXwuIs6moG+rcW4Sh9O9LRRe6hjSAhcf2KVVRUBOzGVmndAvHjl"
    "LmRtddxhVTAPIuc/9sNgu9lo1MwUTAdBgNVHQ4EFgQUh0XTPgd66Q3/MVI2nbVfc3nEx2gwHwYDVR"
    "0jBBgwFoAUh0XTPgd66Q3/MVI2nbVfc3nEx2gwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgN"
    "IADBFAiAoC7DeCwq9g9L11SjhUFKYQNrOzS4ftyT2OYe2RsQ+/AIhALlYqbFpKvok7RWpvVfudhhd"
    "CmrTof/LLV92c+518YJ9MQA=";

static void
fu_pkcs7_func(void)
{
	gboolean ret;
	gsize bufsz = 0;
	g_autofree guint8 *buf = NULL;
	g_autoptr(FuFirmware) img = NULL;
	g_autoptr(FuPkcs7) pkcs7 = fu_pkcs7_new();
	g_autoptr(GBytes) blob = NULL;
	g_autoptr(GError) error = NULL;

	buf = g_base64_decode(pkcs7_base64, &bufsz);
	g_assert_nonnull(buf);
	blob = g_bytes_new_take(g_steal_pointer(&buf), bufsz);

	ret = fu_firmware_parse_bytes(FU_FIRMWARE(pkcs7),
				      blob,
				      0x0,
				      FU_FIRMWARE_PARSE_FLAG_NONE,
				      &error);
	if (!ret && g_error_matches(error, FWUPD_ERROR, FWUPD_ERROR_NOT_SUPPORTED)) {
		g_test_skip("no GnuTLS support");
		return;
	}
	g_assert_no_error(error);
	g_assert_true(ret);

	/* the bundle has a single embedded X.509 certificate */
	img = fu_firmware_get_image_by_idx(FU_FIRMWARE(pkcs7), 0x0, &error);
	g_assert_no_error(error);
	g_assert_nonnull(img);
	g_assert_true(FU_IS_X509_CERTIFICATE(img));
	g_assert_nonnull(
	    g_strstr_len(fu_x509_certificate_get_subject(FU_X509_CERTIFICATE(img)), -1, "fwupd"));
}

/* a DER-encoded PKCS#7 "certs-only" bundle containing a single certificate with the subject
 * "O=Test,CN=Test Bootloader" issued by "O=Test,CN=Test Revocable CA 2011" */
static const gchar *pkcs7_leaf_base64 =
    "MIIBuwYJKoZIhvcNAQcCoIIBrDCCAagCAQExADALBgkqhkiG9w0BBwGgggGQMIIBjDCCATKgAwIB"
    "AgIBAzAKBggqhkjOPQQDAjAwMQ0wCwYDVQQKDARUZXN0MR8wHQYDVQQDDBZUZXN0IFJldm9jYWJs"
    "ZSBDQSAyMDExMCAXDTI2MTEyODE5MDMwMVoYDzIxMjYxMTA0MTkwMzAxWjApMQ0wCwYDVQQKDARU"
    "ZXN0MRgwFgYDVQQDDA9UZXN0IEJvb3Rsb2FkZXIwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQ5"
    "BVCfNtrORRBZz6K5rDyXwEmqQONlM1baUqf46bv5TFRdZ1XV0JEbqkO4T/91c0TPvaaZeyOME/r+"
    "rRpA2y8Bo0IwQDAdBgNVHQ4EFgQUUECanasvl/JjPwC8sU+E4pCpDwEwHwYDVR0jBBgwFoAUVVZj"
    "GnaMhaoClUP1yzi3+Pw62vIwCgYIKoZIzj0EAwIDSAAwRQIhAIQGQ9a2n8rRRNPHH4j/Img6Fnk8"
    "lqgWLpIkPfOSQoLbAiBTVgWIMrDwFTR+jouHwNKbPLNdpD59JYEZzQL5edHezjEA";

static void
fu_pkcs7_pefile_func(void)
{
	gboolean ret;
	gsize bufsz = 0;
	gsize cert_table_offset;
	FuX509Certificate *crt;
	g_autofree guint8 *buf = NULL;
	g_autoptr(FuFirmware) img = fu_firmware_new();
	g_autoptr(FuFirmware) pefile = fu_pefile_firmware_new();
	g_autoptr(FuFirmware) pefile2 = fu_pefile_firmware_new();
	g_autoptr(FuStructPeWinCertificate) st = fu_struct_pe_win_certificate_new();
	g_autoptr(GByteArray) blob = NULL;
	g_autoptr(GBytes) blob_img = g_bytes_new_static("hello world", 11);
	g_autoptr(GBytes) blob_pe = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GPtrArray) crts = NULL;

	/* create a simple PE file */
	fu_firmware_set_id(img, ".text");
	fu_firmware_set_bytes(img, blob_img);
	ret = fu_firmware_add_image(pefile, img, &error);
	g_assert_no_error(error);
	g_assert_true(ret);
	blob = fu_firmware_write_array(pefile, &error);
	g_assert_no_error(error);
	g_assert_nonnull(blob);

	/* append a WIN_CERTIFICATE and point the optional header at it */
	fu_byte_array_set_size(blob, fu_common_align_up(blob->len, 3), 0x0);
	cert_table_offset = blob->len;
	buf = g_base64_decode(pkcs7_leaf_base64, &bufsz);
	fu_struct_pe_win_certificate_set_length(st, FU_STRUCT_PE_WIN_CERTIFICATE_SIZE + bufsz);
	g_byte_array_append(blob, st->buf->data, st->buf->len);
	g_byte_array_append(blob, buf, bufsz);
	fu_byte_array_set_size(blob, fu_common_align_up(blob->len, 3), 0x0);
	ret = fu_memwrite_uint32_safe(
	    blob->data,
	    blob->len,
	    FU_STRUCT_PE_DOS_HEADER_SIZE + FU_STRUCT_PE_COFF_FILE_HEADER_SIZE +
		FU_STRUCT_PE_COFF_OPTIONAL_HEADER64_OFFSET_CERTIFICATE_TABLE,
	    cert_table_offset,
	    G_LITTLE_ENDIAN,
	    &error);
	g_assert_no_error(error);
	g_assert_true(ret);
	ret = fu_memwrite_uint32_safe(
	    blob->data,
	    blob->len,
	    FU_STRUCT_PE_DOS_HEADER_SIZE + FU_STRUCT_PE_COFF_FILE_HEADER_SIZE +
		FU_STRUCT_PE_COFF_OPTIONAL_HEADER64_OFFSET_CERTIFICATE_TABLE + sizeof(guint32),
	    blob->len - cert_table_offset,
	    G_LITTLE_ENDIAN,
	    &error);
	g_assert_no_error(error);
	g_assert_true(ret);

	/* parse it back */
	blob_pe = g_bytes_new(blob->data, blob->len);
	ret = fu_firmware_parse_bytes(pefile2, blob_pe, 0x0, FU_FIRMWARE_PARSE_FLAG_NONE, &error);
	g_assert_no_error(error);
	g_assert_true(ret);
	crts = fu_pefile_firmware_get_certificates(FU_PEFILE_FIRMWARE(pefile2));
#ifndef HAVE_GNUTLS
	g_assert_cmpint(crts->len, ==, 0);
	g_test_skip("no GnuTLS support");
	return;
#endif
	g_assert_cmpint(crts->len, ==, 1);
	crt = g_ptr_array_index(crts, 0);
	g_assert_nonnull(g_strstr_len(fu_x509_certificate_get_subject(crt), -1, "Test Bootloader"));
	g_assert_nonnull(
	    g_strstr_len(fu_x509_certificate_get_issuer(crt), -1, "Test Revocable CA 2011"));
}

static void
fu_pkcs7_parse_invalid_func(void)
{
	gboolean ret;
	g_autoptr(FuPkcs7) pkcs7 = fu_pkcs7_new();
	g_autoptr(GBytes) blob = g_bytes_new_static("notapkcs7", 9);
	g_autoptr(GError) error = NULL;

	ret = fu_firmware_parse_bytes(FU_FIRMWARE(pkcs7),
				      blob,
				      0x0,
				      FU_FIRMWARE_PARSE_FLAG_NONE,
				      &error);
	if (!ret && g_error_matches(error, FWUPD_ERROR, FWUPD_ERROR_NOT_SUPPORTED)) {
		g_test_skip("no GnuTLS support");
		return;
	}
	g_assert_error(error, FWUPD_ERROR, FWUPD_ERROR_INVALID_DATA);
	g_assert_false(ret);
}

int
main(int argc, char **argv)
{
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/fwupd/pkcs7", fu_pkcs7_func);
	g_test_add_func("/fwupd/pkcs7/parse-invalid", fu_pkcs7_parse_invalid_func);
	g_test_add_func("/fwupd/pkcs7/pefile", fu_pkcs7_pefile_func);
	return g_test_run();
}
