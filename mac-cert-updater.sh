#!/bin/bash
set -e

# Skip roots Mozilla has set a "Distrust for TLS After Date" on. A root added to
# the System keychain has no distrust date, so keeping these would trust them
# indefinitely. Set to 0 to include them.
SKIP_DISTRUSTED=1

# Skip roots Mozilla only trusts for email (S/MIME), not websites, unless Chrome
# also trusts them for websites. Set to 1 to skip them.
SKIP_EMAIL_ONLY=0

# Run from the repo folder so paths work wherever the script is launched from
cd "$(dirname "$0")"

DATA_DIR="data"
mkdir -p "$DATA_DIR"

# Download with TLS verification first; only fall back to -k (insecure) if that fails,
# e.g. on old macOS versions missing the newer root certs needed to verify the server.
download() {
    local url="$1" out="$2"
    if curl -sSfL "$url" -o "$out" 2>/dev/null; then
        return 0
    fi
    echo "WARNING: verified download failed for $url (possibly missing root certs)"
    echo "         retrying without verification (curl -k)..."
    curl -k -sSfL "$url" -o "$out"
}

# Split a file containing PEM blocks into <prefix>_NNN.pem files in the current folder
extract_pems() {
    local prefix="$1" src="$2"
    awk -v prefix="$prefix" '
      /-----BEGIN CERTIFICATE-----/ {
        in_cert = 1
        file = sprintf("%s_%03d.pem", prefix, count++)
        print "-----BEGIN CERTIFICATE-----" > file
        next
      }
      in_cert {
        if ($0 ~ /-----END CERTIFICATE-----/) {
          print "-----END CERTIFICATE-----" >> file
          close(file)
          in_cert = 0
          next
        }
        print >> file
      }
    ' "$src"
}

############################################
# 1. Mozilla Root Store (PEM-only)
############################################

MOZ_URL="https://ccadb.my.salesforce-sites.com/mozilla/IncludedRootCertificateReportPEMCSV"

echo "Downloading Mozilla root store..."
download "$MOZ_URL" "$DATA_DIR/mozilla.csv"

# Mozilla roots with a TLS distrust date, and roots trusted for email only
# (SHA-256 fingerprints, uppercase)
DISTRUSTED="$DATA_DIR/distrusted.txt"
EMAIL_ONLY="$DATA_DIR/email_only.txt"
awk -F'","' '/^"/ && NR>1 && $13 != "" { print toupper($6) }' "$DATA_DIR/mozilla.csv" > "$DISTRUSTED"
awk -F'","' '/^"/ && NR>1 && $13 == "" && $12 !~ /Websites/ { print toupper($6) }' "$DATA_DIR/mozilla.csv" > "$EMAIL_ONLY"
echo "Mozilla roots with a TLS distrust date: $(wc -l < "$DISTRUSTED" | tr -d ' ')"
echo "Mozilla roots trusted for email only: $(wc -l < "$EMAIL_ONLY" | tr -d ' ')"

echo "Extracting PEM certificates from Mozilla CSV..."
cd "$DATA_DIR"
rm -f mozilla_*.pem
extract_pems mozilla mozilla.csv
cd ..

############################################
# 2. Google Chrome Root Store (PEM-only)
############################################

CHR_URL="https://raw.githubusercontent.com/chromium/chromium/refs/heads/main/net/data/ssl/chrome_root_store/root_store.certs"

echo "Downloading Google Chrome root store..."
download "$CHR_URL" "$DATA_DIR/chrome-certs.txt"

echo "Extracting PEM certificates from Google Chrome certs..."
cd "$DATA_DIR"
rm -f chrome_*.pem
extract_pems chrome chrome-certs.txt
cd ..

# Fingerprints of the Chrome roots (all trusted by Chrome for websites)
CHROME_FPS="$DATA_DIR/chrome_fingerprints.txt"
: > "$CHROME_FPS"
for pem in "$DATA_DIR"/chrome_*.pem; do
    openssl x509 -inform PEM -outform DER -in "$pem" | shasum -a 256 | awk '{print toupper($1)}' >> "$CHROME_FPS"
done

############################################
# 3. Deduplicate, filter and install
############################################

echo "Installing certificates into the System keychain..."

FINGERPRINTS="$DATA_DIR/fingerprints.txt"
: > "$FINGERPRINTS"

count_mozilla=0
count_google=0
dedupe_count=0
distrust_count=0
email_only_count=0

for pem in "$DATA_DIR"/mozilla_*.pem "$DATA_DIR"/chrome_*.pem; do
    der="${pem%.pem}.der"
    openssl x509 -inform PEM -outform DER -in "$pem" -out "$der"
    fp=$(shasum -a 256 "$der" | awk '{print toupper($1)}')

    if [ "$SKIP_DISTRUSTED" = "1" ] && grep -qx "$fp" "$DISTRUSTED"; then
        distrust_count=$((distrust_count+1))
    elif [ "$SKIP_EMAIL_ONLY" = "1" ] && grep -qx "$fp" "$EMAIL_ONLY" && ! grep -qx "$fp" "$CHROME_FPS"; then
        email_only_count=$((email_only_count+1))
    elif grep -qx "$fp" "$FINGERPRINTS"; then
        # Already installed from the other list
        dedupe_count=$((dedupe_count+1))
    else
        echo "$fp" >> "$FINGERPRINTS"
        sudo security add-trusted-cert -k /Library/Keychains/System.keychain -r trustRoot -d "$der"
        case "$(basename "$pem")" in
            mozilla_*) count_mozilla=$((count_mozilla+1)) ;;
            *)         count_google=$((count_google+1)) ;;
        esac
    fi

    rm "$pem" "$der"
done

echo ""
echo "==================== Summary ===================="
echo "Mozilla certificates installed:       $count_mozilla"
echo "Google Chrome-only certs installed:   $count_google"
echo "Duplicates skipped:                   $dedupe_count"
echo "Distrusted skipped:                   $distrust_count (SKIP_DISTRUSTED=$SKIP_DISTRUSTED)"
echo "Email-only skipped:                   $email_only_count (SKIP_EMAIL_ONLY=$SKIP_EMAIL_ONLY)"
echo "================================================="
echo "Done."
