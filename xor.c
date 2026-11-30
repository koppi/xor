#ifndef _WIN32
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#endif

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifdef _WIN32
#define _CRT_SECURE_NO_WARNINGS
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#include <wincrypt.h>
#define xor_close _close
#else
#include <fcntl.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/random.h>
#endif
#define xor_close close
#endif

#define CHUNK_SIZE (1024 * 1024)
#define TAG_SIZE 32
#define MAC_KEY_SIZE 32

/* ------------------------------------------------------------------------- */
/* Secure memory wiping (volatile store prevents optimization away)          */
/* ------------------------------------------------------------------------- */

static void secure_zero(void *p, size_t len)
{
	volatile unsigned char *q = (volatile unsigned char *)p;
	while (len--)
		*q++ = 0;
}

/* ------------------------------------------------------------------------- */
/* SHA-256 (needed for HMAC, which authenticates the ciphertext)             */
/* ------------------------------------------------------------------------- */

typedef struct {
	uint32_t h[8];
	uint64_t bitlen;
	size_t used;
	unsigned char block[64];
} sha256_ctx;

static const uint32_t sha256_k[64] = {
	0x428a2f98UL, 0x71374491UL, 0xb5c0fbcfUL, 0xe9b5dba5UL,
	0x3956c25bUL, 0x59f111f1UL, 0x923f82a4UL, 0xab1c5ed5UL,
	0xd807aa98UL, 0x12835b01UL, 0x243185beUL, 0x550c7dc3UL,
	0x72be5d74UL, 0x80deb1feUL, 0x9bdc06a7UL, 0xc19bf174UL,
	0xe49b69c1UL, 0xefbe4786UL, 0x0fc19dc6UL, 0x240ca1ccUL,
	0x2de92c6fUL, 0x4a7484aaUL, 0x5cb0a9dcUL, 0x76f988daUL,
	0x983e5152UL, 0xa831c66dUL, 0xb00327c8UL, 0xbf597fc7UL,
	0xc6e00bf3UL, 0xd5a79147UL, 0x06ca6351UL, 0x14292967UL,
	0x27b70a85UL, 0x2e1b2138UL, 0x4d2c6dfcUL, 0x53380d13UL,
	0x650a7354UL, 0x766a0abbUL, 0x81c2c92eUL, 0x92722c85UL,
	0xa2bfe8a1UL, 0xa81a664bUL, 0xc24b8b70UL, 0xc76c51a3UL,
	0xd192e819UL, 0xd6990624UL, 0xf40e3585UL, 0x106aa070UL,
	0x19a4c116UL, 0x1e376c08UL, 0x2748774cUL, 0x34b0bcb5UL,
	0x391c0cb3UL, 0x4ed8aa4aUL, 0x5b9cca4fUL, 0x682e6ff3UL,
	0x748f82eeUL, 0x78a5636fUL, 0x84c87814UL, 0x8cc70208UL,
	0x90befffaUL, 0xa4506cebUL, 0xbef9a3f7UL, 0xc67178f2UL
};

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_init(sha256_ctx *ctx)
{
	ctx->h[0] = 0x6a09e667UL;
	ctx->h[1] = 0xbb67ae85UL;
	ctx->h[2] = 0x3c6ef372UL;
	ctx->h[3] = 0xa54ff53aUL;
	ctx->h[4] = 0x510e527fUL;
	ctx->h[5] = 0x9b05688cUL;
	ctx->h[6] = 0x1f83d9abUL;
	ctx->h[7] = 0x5be0cd19UL;
	ctx->bitlen = 0;
	ctx->used = 0;
}

static void sha256_transform(sha256_ctx *ctx, const unsigned char block[64])
{
	uint32_t w[64];
	uint32_t a, b, c, d, e, f, g, h;
	int i;

	for (i = 0; i < 16; i++)
		w[i] = ((uint32_t)block[4 * i] << 24) |
		       ((uint32_t)block[4 * i + 1] << 16) |
		       ((uint32_t)block[4 * i + 2] << 8) |
		       (uint32_t)block[4 * i + 3];
	for (i = 16; i < 64; i++) {
		uint32_t s0 = ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}

	a = ctx->h[0]; b = ctx->h[1]; c = ctx->h[2]; d = ctx->h[3];
	e = ctx->h[4]; f = ctx->h[5]; g = ctx->h[6]; h = ctx->h[7];

	for (i = 0; i < 64; i++) {
		uint32_t s1 = ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25);
		uint32_t ch = (e & f) ^ ((~e) & g);
		uint32_t t1 = h + s1 + ch + sha256_k[i] + w[i];
		uint32_t s0 = ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t t2 = s0 + maj;

		h = g; g = f; f = e; e = d + t1;
		d = c; c = b; b = a; a = t1 + t2;
	}

	ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += c; ctx->h[3] += d;
	ctx->h[4] += e; ctx->h[5] += f; ctx->h[6] += g; ctx->h[7] += h;
	secure_zero(w, sizeof(w));
}

static void sha256_update(sha256_ctx *ctx, const unsigned char *data, size_t len)
{
	ctx->bitlen += (uint64_t)len * 8;
	while (len > 0) {
		size_t take = 64 - ctx->used;
		if (take > len)
			take = len;
		memcpy(ctx->block + ctx->used, data, take);
		ctx->used += take;
		data += take;
		len -= take;
		if (ctx->used == 64) {
			sha256_transform(ctx, ctx->block);
			ctx->used = 0;
		}
	}
}

static void sha256_final(sha256_ctx *ctx, unsigned char out[32])
{
	uint64_t bitlen = ctx->bitlen;
	int i;

	ctx->block[ctx->used++] = 0x80;
	if (ctx->used > 56) {
		memset(ctx->block + ctx->used, 0, 64 - ctx->used);
		sha256_transform(ctx, ctx->block);
		ctx->used = 0;
	}
	memset(ctx->block + ctx->used, 0, 56 - ctx->used);
	for (i = 0; i < 8; i++)
		ctx->block[56 + i] = (unsigned char)(bitlen >> (56 - 8 * i));
	sha256_transform(ctx, ctx->block);

	for (i = 0; i < 8; i++) {
		out[4 * i]     = (unsigned char)(ctx->h[i] >> 24);
		out[4 * i + 1] = (unsigned char)(ctx->h[i] >> 16);
		out[4 * i + 2] = (unsigned char)(ctx->h[i] >> 8);
		out[4 * i + 3] = (unsigned char)ctx->h[i];
	}
	secure_zero(ctx, sizeof(*ctx));
}

/* ------------------------------------------------------------------------- */
/* HMAC-SHA256 with a fresh, random, single-use 256-bit key                  */
/* ------------------------------------------------------------------------- */

typedef struct {
	sha256_ctx inner;
	sha256_ctx outer;
} hmac_ctx;

static void hmac_init(hmac_ctx *hmac, const unsigned char *key, size_t keylen)
{
	unsigned char k[64], ipad[64], opad[64];
	int i;

	if (keylen > 64) {
		sha256_ctx c;
		sha256_init(&c);
		sha256_update(&c, key, keylen);
		sha256_final(&c, k);
		keylen = 32;
	} else {
		memcpy(k, key, keylen);
	}
	memset(k + keylen, 0, 64 - keylen);
	for (i = 0; i < 64; i++) {
		ipad[i] = (unsigned char)(k[i] ^ 0x36);
		opad[i] = (unsigned char)(k[i] ^ 0x5c);
	}
	sha256_init(&hmac->inner);
	sha256_init(&hmac->outer);
	sha256_update(&hmac->inner, ipad, 64);
	sha256_update(&hmac->outer, opad, 64);
	secure_zero(k, sizeof(k));
	secure_zero(ipad, sizeof(ipad));
	secure_zero(opad, sizeof(opad));
}

static void hmac_update(hmac_ctx *hmac, const unsigned char *data, size_t len)
{
	sha256_update(&hmac->inner, data, len);
}

static void hmac_final(hmac_ctx *hmac, unsigned char out[32])
{
	unsigned char inner_digest[32];
	sha256_final(&hmac->inner, inner_digest);
	sha256_update(&hmac->outer, inner_digest, 32);
	sha256_final(&hmac->outer, out);
	secure_zero(inner_digest, sizeof(inner_digest));
}

static int constant_time_eq(const unsigned char *a, const unsigned char *b, size_t len)
{
	unsigned char diff = 0;
	size_t i;
	for (i = 0; i < len; i++)
		diff |= (unsigned char)(a[i] ^ b[i]);
	return diff == 0;
}

/* ------------------------------------------------------------------------- */
/* Randomness: getrandom() / BCryptGenRandom, with CSPRNG fallbacks           */
/* ------------------------------------------------------------------------- */

#ifndef _WIN32
static FILE *urandom_stream = NULL;
#endif

#ifdef _WIN32
static int win32_random_buf(unsigned char *buf, size_t len)
{
	HMODULE bcrypt = LoadLibraryA("bcrypt.dll");
	if (bcrypt) {
		typedef LONG (WINAPI *genrandom_fn)(void *, unsigned char *, ULONG, ULONG);
		genrandom_fn gen;
		FARPROC proc = GetProcAddress(bcrypt, "BCryptGenRandom");
		if (proc && sizeof(proc) == sizeof(gen)) {
			/* memcpy avoids a cast between incompatible function pointer types. */
			memcpy(&gen, &proc, sizeof(gen));
			LONG status = gen(NULL, buf, (ULONG)len, 0x00000002UL); /* BCRYPT_USE_SYSTEM_PREFERRED_RNG */
			FreeLibrary(bcrypt);
			if (status == 0)
				return 0;
		} else {
			FreeLibrary(bcrypt);
		}
	}
	/* Fallback: legacy CSPRNG, still cryptographically secure. */
	{
		HCRYPTPROV prov;
		if (!CryptAcquireContextA(&prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT))
			return -1;
		if (!CryptGenRandom(prov, (DWORD)len, (BYTE *)buf)) {
			CryptReleaseContext(prov, 0);
			return -1;
		}
		CryptReleaseContext(prov, 0);
	}
	return 0;
}
#endif

static int random_buf(unsigned char *buf, size_t len)
{
#ifdef _WIN32
	return win32_random_buf(buf, len);
#else
	size_t off = 0;
#ifdef __linux__
	while (off < len) {
		ssize_t n = getrandom(buf + off, len - off, 0);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			break; /* fall back to /dev/urandom */
		}
		if (n == 0)
			break;
		off += (size_t)n;
	}
#endif
	if (off < len) {
		if (!urandom_stream)
			urandom_stream = fopen("/dev/urandom", "rb");
		if (!urandom_stream)
			return -1;
		if (fread(buf + off, 1, len - off, urandom_stream) != len - off)
			return -1;
		off = len;
	}
	return 0;
#endif
}

static void random_fini(void)
{
#ifndef _WIN32
	if (urandom_stream) {
		fclose(urandom_stream);
		urandom_stream = NULL;
	}
#endif
}

/* ------------------------------------------------------------------------- */
/* File helpers: refuse dangerous aliases, create files owner-only           */
/* ------------------------------------------------------------------------- */

static int same_path(const char *a, const char *b)
{
	if (strcmp(a, b) == 0)
		return 1;
#ifdef _WIN32
	{
		char fa[MAX_PATH], fb[MAX_PATH];
		if (_fullpath(fa, a, MAX_PATH) && _fullpath(fb, b, MAX_PATH))
			return _stricmp(fa, fb) == 0;
	}
#else
	{
		struct stat sa, sb;
		if (stat(a, &sa) == 0 && stat(b, &sb) == 0 &&
		    sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino)
			return 1;
	}
#endif
	return 0;
}

static int restrict_file(FILE *f, const char *path)
{
#ifdef _WIN32
	(void)f;
	return _chmod(path, _S_IREAD | _S_IWRITE) == 0 ? 0 : -1;
#else
	if (fchmod(fileno(f), S_IRUSR | S_IWUSR) != 0)
		return -1;
	(void)path;
	return 0;
#endif
}

/* exclusive != 0 creates with O_EXCL so an existing key can never be reused */
static FILE *open_new_file(const char *path, int exclusive)
{
	int fd;
	FILE *f;
#ifdef _WIN32
	int flags = _O_WRONLY | _O_CREAT | _O_BINARY | (exclusive ? _O_EXCL : _O_TRUNC);
	fd = _open(path, flags, _S_IREAD | _S_IWRITE);
#else
	int flags = O_WRONLY | O_CREAT | (exclusive ? O_EXCL : O_TRUNC);
	fd = open(path, flags, S_IRUSR | S_IWUSR);
#endif
	if (fd < 0)
		return NULL;
#ifdef _WIN32
	f = _fdopen(fd, "wb");
#else
	f = fdopen(fd, "wb");
#endif
	if (!f) {
		xor_close(fd);
		return NULL;
	}
	if (restrict_file(f, path) != 0) {
		fclose(f);
		return NULL;
	}
	return f;
}

static int seek_file(FILE *f, uint64_t offset)
{
#ifdef _WIN32
	return _fseeki64(f, (int64_t)offset, SEEK_SET);
#else
	return fseeko(f, (off_t)offset, SEEK_SET);
#endif
}

/* ------------------------------------------------------------------------- */
/* Command line                                                              */
/* ------------------------------------------------------------------------- */

static void usage(void)
{
	fprintf(stderr,
		"xor - authenticated one-time-pad file encryption/decryption\n"
		"\n"
		"Usage:\n"
		"  xor -e [-f] <keyfile> -i <input> -o <output>  # encrypt\n"
		"  xor -d <keyfile> -i <input> -o <output>       # decrypt\n"
		"  xor -h | --help                               # show this help\n"
		"\n"
		"Options:\n"
		"  -e, --encrypt <keyfile>  Encrypt; create a new keyfile (0600)\n"
		"  -d, --decrypt <keyfile>  Decrypt; verify the authentication tag\n"
		"  -i, --input <file>       Input file\n"
		"  -o, --output <file>      Output file (0600)\n"
		"  -f, --force              DANGEROUS: overwrite an existing keyfile\n"
		"  -h, --help               Show this help message\n"
		"\n"
		"Format: keyfile = 32-byte MAC key || one-time pad;\n"
		"        output  = ciphertext || 32-byte HMAC-SHA256 tag.\n"
		"A keyfile must never be reused: find a new one for every message.\n"
	);
	fflush(stderr);
	exit(EXIT_SUCCESS);
}

static void usage_error(void)
{
	fprintf(stderr,
		"Usage: xor -e [-f] <keyfile> -i <input> -o <output>\n"
		"       xor -d <keyfile> -i <input> -o <output>\n"
		"       xor -h | --help\n"
		"\n"
		"Use -h or --help for detailed help.\n"
	);
	fflush(stderr);
	exit(EXIT_FAILURE);
}

/* Flags may appear before or after an option that takes a value. */
static const char *option_value(int argc, char **argv, int *i, int *force)
{
	int j = *i + 1;
	while (j < argc &&
	       (strcmp(argv[j], "-f") == 0 || strcmp(argv[j], "--force") == 0 ||
	        strcmp(argv[j], "-h") == 0 || strcmp(argv[j], "--help") == 0)) {
		if (strcmp(argv[j], "-h") == 0 || strcmp(argv[j], "--help") == 0)
			usage();
		*force = 1;
		j++;
	}
	if (j >= argc) {
		fprintf(stderr, "Missing argument for %s\n", argv[*i]);
		usage_error();
	}
	*i = j;
	return argv[j];
}

int main(int argc, char **argv)
{
	struct stat sb_input, sb_key;
	FILE *finput = NULL, *fkey = NULL, *foutput = NULL;
	int do_encrypt = 0, do_decrypt = 0, force = 0;
	char *keyfile = NULL, *input = NULL, *output = NULL;
	int ret = EXIT_SUCCESS;
	uint64_t input_size, cipher_size, remaining;
	unsigned char *buf = NULL;
	unsigned char *keybuf = NULL;
	unsigned char mac_key[MAC_KEY_SIZE];
	unsigned char tag[TAG_SIZE], computed_tag[TAG_SIZE];
	hmac_ctx hmac;
	int hmac_active = 0, key_created = 0, output_created = 0;
	int i = 1;

#define OPTION_SET(longopt,shortopt) (strcmp(argv[i], longopt)==0 || strcmp(argv[i], shortopt)==0)

	while (i < argc) {
		if (OPTION_SET("--encrypt", "-e")) {
			do_encrypt = 1;
			keyfile = (char *)option_value(argc, argv, &i, &force);
		} else if (OPTION_SET("--decrypt", "-d")) {
			do_decrypt = 1;
			keyfile = (char *)option_value(argc, argv, &i, &force);
		} else if (OPTION_SET("--input", "-i")) {
			input = (char *)option_value(argc, argv, &i, &force);
		} else if (OPTION_SET("--output", "-o")) {
			output = (char *)option_value(argc, argv, &i, &force);
		} else if (OPTION_SET("--force", "-f")) {
			force = 1;
		} else if (OPTION_SET("--help", "-h")) {
			usage();
		} else {
			fprintf(stderr, "Unknown option: %s\n", argv[i]);
			usage_error();
		}
		i++;
	}

	if (argc == 1)
		usage_error();

	if (input == NULL || output == NULL || keyfile == NULL || do_encrypt == do_decrypt)
		usage_error();

	/* Never let input, key and output be the same file (also via symlinks
	 * and equivalent paths on POSIX). Do this before creating anything. */
	if (same_path(input, keyfile) || same_path(input, output) || same_path(keyfile, output)) {
		fprintf(stderr, "error: input, keyfile and output must be different files. Exiting.\n");
		ret = EXIT_FAILURE;
		goto cleanup;
	}

	/* Open the input first and fstat the descriptor: no stat/open race. */
	if (!(finput = fopen(input, "rb"))) {
		fprintf(stderr, "error opening '%s'. Exiting.\n", input);
		ret = EXIT_FAILURE;
		goto cleanup;
	}
	if (fstat(fileno(finput), &sb_input) != 0 || sb_input.st_size < 0) {
		perror("fstat(input)");
		ret = EXIT_FAILURE;
		goto cleanup;
	}
	input_size = (uint64_t)sb_input.st_size;

	buf = (unsigned char *)malloc(CHUNK_SIZE);
	if (!buf) {
		perror("malloc");
		ret = EXIT_FAILURE;
		goto cleanup;
	}
	keybuf = (unsigned char *)malloc(CHUNK_SIZE);
	if (!keybuf) {
		perror("malloc");
		ret = EXIT_FAILURE;
		goto cleanup;
	}

	memset(mac_key, 0, sizeof(mac_key));
	memset(tag, 0, sizeof(tag));
	memset(computed_tag, 0, sizeof(computed_tag));

	if (do_encrypt) {
		/* O_EXCL makes accidental key reuse (overwrite) impossible. */
		fkey = open_new_file(keyfile, !force);
		if (!fkey) {
			perror("creating keyfile");
			ret = EXIT_FAILURE;
			goto cleanup;
		}
		key_created = 1;

		if (random_buf(mac_key, MAC_KEY_SIZE) != 0) {
			fprintf(stderr, "error: getting random bytes. Exiting.\n");
			ret = EXIT_FAILURE;
			goto cleanup;
		}
		if (fwrite(mac_key, 1, MAC_KEY_SIZE, fkey) != MAC_KEY_SIZE) {
			fprintf(stderr, "error: writing to key file. Exiting.\n");
			ret = EXIT_FAILURE;
			goto cleanup;
		}

		foutput = open_new_file(output, 0);
		if (!foutput) {
			perror("creating output");
			ret = EXIT_FAILURE;
			goto cleanup;
		}
		output_created = 1;

		hmac_init(&hmac, mac_key, MAC_KEY_SIZE);
		hmac_active = 1;

		remaining = input_size;
		while (remaining > 0) {
			size_t to_read = (remaining > CHUNK_SIZE) ? CHUNK_SIZE : (size_t)remaining;
			size_t n = fread(buf, 1, to_read, finput);
			size_t j;
			if (n == 0) {
				fprintf(stderr, "error reading from input file\n");
				ret = EXIT_FAILURE;
				goto cleanup;
			}
			if (random_buf(keybuf, n) != 0) {
				fprintf(stderr, "error: getting random bytes. Exiting.\n");
				ret = EXIT_FAILURE;
				goto cleanup;
			}
			if (fwrite(keybuf, 1, n, fkey) != n) {
				fprintf(stderr, "error: writing to key file. Exiting.\n");
				ret = EXIT_FAILURE;
				goto cleanup;
			}
			for (j = 0; j < n; j++)
				buf[j] ^= keybuf[j];
			hmac_update(&hmac, buf, n); /* authenticate ciphertext */
			if (fwrite(buf, 1, n, foutput) != n) {
				fprintf(stderr, "error: writing to output file. Exiting.\n");
				ret = EXIT_FAILURE;
				goto cleanup;
			}
			remaining -= n;
		}

		hmac_final(&hmac, tag);
		hmac_active = 0;
		/* Tag is appended: seeking back would overwrite ciphertext. */
		if (fflush(foutput) != 0 || fwrite(tag, 1, TAG_SIZE, foutput) != TAG_SIZE ||
		    fflush(foutput) != 0) {
			fprintf(stderr, "error: writing authentication tag. Exiting.\n");
			ret = EXIT_FAILURE;
			goto cleanup;
		}
		if (fflush(fkey) != 0) {
			fprintf(stderr, "error: flushing key file. Exiting.\n");
			ret = EXIT_FAILURE;
			goto cleanup;
		}
	} else { /* decrypt */
		if (!(fkey = fopen(keyfile, "rb"))) {
			fprintf(stderr, "error opening '%s'. Exiting.\n", keyfile);
			ret = EXIT_FAILURE;
			goto cleanup;
		}
		if (fstat(fileno(fkey), &sb_key) != 0 || sb_key.st_size < 0) {
			perror("fstat(keyfile)");
			ret = EXIT_FAILURE;
			goto cleanup;
		}
		if (input_size < TAG_SIZE) {
			fprintf(stderr, "error: input is too short to contain an authentication tag. Exiting.\n");
			ret = EXIT_FAILURE;
			goto cleanup;
		}
		cipher_size = input_size - TAG_SIZE;
		if ((uint64_t)sb_key.st_size < MAC_KEY_SIZE + cipher_size) {
			fprintf(stderr, "error: key file '%s' is too short. Exiting.\n", keyfile);
			ret = EXIT_FAILURE;
			goto cleanup;
		}

		if (seek_file(finput, cipher_size) != 0 ||
		    fread(tag, 1, TAG_SIZE, finput) != TAG_SIZE ||
		    fread(mac_key, 1, MAC_KEY_SIZE, fkey) != MAC_KEY_SIZE) {
			fprintf(stderr, "error: reading tag or MAC key. Exiting.\n");
			ret = EXIT_FAILURE;
			goto cleanup;
		}

		/* Pass 1: verify the whole ciphertext before writing any plaintext. */
		hmac_init(&hmac, mac_key, MAC_KEY_SIZE);
		hmac_active = 1;
		if (seek_file(finput, 0) != 0) {
			perror("seek(input)");
			ret = EXIT_FAILURE;
			goto cleanup;
		}
		remaining = cipher_size;
		while (remaining > 0) {
			size_t to_read = (remaining > CHUNK_SIZE) ? CHUNK_SIZE : (size_t)remaining;
			size_t n = fread(buf, 1, to_read, finput);
			if (n == 0) {
				fprintf(stderr, "error reading from input file\n");
				ret = EXIT_FAILURE;
				goto cleanup;
			}
			hmac_update(&hmac, buf, n);
			remaining -= n;
		}
		hmac_final(&hmac, computed_tag);
		hmac_active = 0;
		if (!constant_time_eq(tag, computed_tag, TAG_SIZE)) {
			fprintf(stderr, "error: authentication failed: wrong key or modified ciphertext. Exiting.\n");
			ret = EXIT_FAILURE;
			goto cleanup;
		}

		/* Pass 2: authenticated, so now produce the plaintext. */
		if (seek_file(finput, 0) != 0 || seek_file(fkey, MAC_KEY_SIZE) != 0) {
			perror("seek");
			ret = EXIT_FAILURE;
			goto cleanup;
		}
		foutput = open_new_file(output, 0);
		if (!foutput) {
			perror("creating output");
			ret = EXIT_FAILURE;
			goto cleanup;
		}
		output_created = 1;

		remaining = cipher_size;
		while (remaining > 0) {
			size_t to_read = (remaining > CHUNK_SIZE) ? CHUNK_SIZE : (size_t)remaining;
			size_t n = fread(buf, 1, to_read, finput);
			size_t j;
			if (n == 0) {
				fprintf(stderr, "error reading from input file\n");
				ret = EXIT_FAILURE;
				goto cleanup;
			}
			if (fread(keybuf, 1, n, fkey) != n) {
				fprintf(stderr, "error: reading from key file '%s'. Exiting.\n", keyfile);
				ret = EXIT_FAILURE;
				goto cleanup;
			}
			for (j = 0; j < n; j++)
				buf[j] ^= keybuf[j];
			if (fwrite(buf, 1, n, foutput) != n) {
				fprintf(stderr, "error: writing to output file. Exiting.\n");
				ret = EXIT_FAILURE;
				goto cleanup;
			}
			remaining -= n;
		}
		if (fflush(foutput) != 0) {
			fprintf(stderr, "error: flushing output file. Exiting.\n");
			ret = EXIT_FAILURE;
			goto cleanup;
		}
	}

cleanup:
	if (hmac_active)
		secure_zero(&hmac, sizeof(hmac));
	secure_zero(mac_key, sizeof(mac_key));
	secure_zero(tag, sizeof(tag));
	secure_zero(computed_tag, sizeof(computed_tag));
	if (keybuf) {
		secure_zero(keybuf, CHUNK_SIZE);
		free(keybuf);
	}
	if (buf) {
		secure_zero(buf, CHUNK_SIZE);
		free(buf);
	}
	if (finput)
		fclose(finput);
	if (fkey)
		fclose(fkey);
	if (foutput)
		fclose(foutput);
	random_fini();
	/* Never leave partial or forged files behind. */
	if (ret != EXIT_SUCCESS) {
		if (output_created && output)
			remove(output);
		if (key_created && keyfile)
			remove(keyfile);
	}

	return ret;
}
