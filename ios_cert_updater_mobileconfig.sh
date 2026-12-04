#!/bin/bash
set -e

# Skip roots Mozilla has set a "Distrust for TLS After Date" on. A profile-installed
# root has no distrust date, so keeping these would trust them indefinitely.
# Set to 0 to include them.
SKIP_DISTRUSTED=1

# Skip roots Mozilla only trusts for email (S/MIME), not websites, unless Chrome
# also trusts them for websites. Set to 1 to skip them.
SKIP_EMAIL_ONLY=0

# Run from the repo folder so paths work wherever the script is launched from
cd "$(dirname "$0")"

DATA_DIR="data"
mkdir -p "$DATA_DIR"

count_mozilla=0
count_google=0

TRUST_DIR="apple-trust-stores"        # Apple trusted-root lists, one ios_XX.tsv per iOS major version
OUT_DIR="ios-profiles"     # output: one ios_XX.mobileconfig per version
IDENTIFIER="com.rootcerts.updater.ios"   # stable identifier prefix

# Apple only publishes one list per major version for iOS 11 and earlier, and it is the
# list for the newest point release (e.g. iOS 9.2), not .0. For these versions a root
# only counts as "already trusted" if the previous major version's list has it too.
ARCHIVED_VERSIONS="07 08 09 10 11"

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

echo "Generating iOS mobileconfigs..."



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

awk '
  # Start of PEM block
  /-----BEGIN CERTIFICATE-----/ {
    in_cert = 1
    file = sprintf("mozilla_%03d.pem", count++)
    print "-----BEGIN CERTIFICATE-----" > file
    next
  }

  # Inside PEM block
  in_cert {
    # If this line is the END marker, write it and close
    if ($0 ~ /-----END CERTIFICATE-----/) {
      print "-----END CERTIFICATE-----" >> file
      close(file)
      in_cert = 0
      next
    }

    # Otherwise write the line normally
    print >> file
  }
' mozilla.csv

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

awk '
  # Start of PEM block
  /-----BEGIN CERTIFICATE-----/ {
    in_cert = 1
    file = sprintf("chrome_%03d.pem", count++)
    print "-----BEGIN CERTIFICATE-----" > file
    next
  }

  # Inside PEM block
  in_cert {
    # If this line is the END marker, write it and close
    if ($0 ~ /-----END CERTIFICATE-----/) {
      print "-----END CERTIFICATE-----" >> file
      close(file)
      in_cert = 0
      next
    }

    # Otherwise write the line normally
    print >> file
  }
' chrome-certs.txt

cd ..


echo "Deduplicating certificates..."

mkdir -p "$DATA_DIR/unique_roots"
rm -f "$DATA_DIR/unique_roots/"*

FINGERPRINTS="$DATA_DIR/fingerprints.txt"
rm -f "$FINGERPRINTS"
touch "$FINGERPRINTS"

dedupe_count=0
total_count=0
distrust_count=0
email_only_count=0

# Fingerprints of the Chrome roots (all trusted by Chrome for websites)
CHROME_FPS="$DATA_DIR/chrome_fingerprints.txt"
: > "$CHROME_FPS"
for pem in "$DATA_DIR"/chrome_*.pem; do
    openssl x509 -inform PEM -outform DER -in "$pem" | shasum -a 256 | awk '{print toupper($1)}' >> "$CHROME_FPS"
done

for pem in "$DATA_DIR"/mozilla_*.pem "$DATA_DIR"/chrome_*.pem; do
    der="${pem%.pem}.der"
    openssl x509 -inform PEM -outform DER -in "$pem" -out "$der"

    fp=$(shasum -a 256 "$der" | awk '{print $1}')
    total_count=$((total_count+1))

    if [ "$SKIP_DISTRUSTED" = "1" ] && grep -qix "$fp" "$DISTRUSTED"; then
        # Distrusted by Mozilla for websites
        distrust_count=$((distrust_count+1))
    elif [ "$SKIP_EMAIL_ONLY" = "1" ] && grep -qix "$fp" "$EMAIL_ONLY" && ! grep -qix "$fp" "$CHROME_FPS"; then
        # Mozilla trusts it for email only and Chrome doesn't include it
        email_only_count=$((email_only_count+1))
    elif grep -q "$fp" "$FINGERPRINTS"; then
        # Duplicate
        dedupe_count=$((dedupe_count+1))
    else
        # First time seeing this certificate
        echo "$fp" >> "$FINGERPRINTS"
        cp "$der" "$DATA_DIR/unique_roots/$(basename "$der")"
    fi

    rm "$pem" "$der"
done

echo "Total certificates processed: $total_count"
echo "Duplicates removed: $dedupe_count"
echo "Distrusted skipped: $distrust_count (SKIP_DISTRUSTED=$SKIP_DISTRUSTED)"
echo "Email-only skipped: $email_only_count (SKIP_EMAIL_ONLY=$SKIP_EMAIL_ONLY)"
echo "Unique certificates: $(wc -l < "$FINGERPRINTS")"


# Get a human-readable name for a DER certificate: CN, else OU, else O, else filename
cert_display_name() {
    local der="$1" subj name attr
    subj=$(openssl x509 -inform DER -in "$der" -noout -subject -nameopt RFC2253,-esc_msb 2>/dev/null | sed -E 's/^subject= *//')
    for attr in CN OU O; do
        name=$(printf '%s\n' "$subj" | grep -oE "(^|,)$attr=([^,\\\\]|\\\\.)*" | head -n1 | sed -E "s/^,?$attr=//")
        [ -n "$name" ] && break
    done
    [ -z "$name" ] && name=$(basename "$der")
    # Unescape RFC2253 escapes (\, \+ \" etc.), then XML-escape
    printf '%s' "$name" | sed -E 's/\\(.)/\1/g; s/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g'
}


# Match keys for an Apple list: SHA-256 fingerprints, plus serial+name pairs
# (older lists have no fingerprints). Names are lowercased, alphanumerics only.
apple_keys() {
    LC_ALL=C awk -F'\t' 'NR>1 && $1=="trusted" {
        sn=toupper($7); gsub(/[^0-9A-F]/,"",sn); sub(/^0+/,"",sn)
        n=tolower($2); gsub(/[^a-z0-9]/,"",n)
        i=tolower($3); gsub(/[^a-z0-9]/,"",i)
        if ($10 != "") print "FP:" toupper($10)
        print "SN:" sn ":" n
        print "SN:" sn ":" i
    }' "$1" | sort -u
}

# Same keys for one of our roots (fingerprint, serial+subject CN, serial+issuer CN)
cert_keys() {
    local der="$1" fp sn subj iss
    fp=$(shasum -a 256 "$der" | awk '{print toupper($1)}')
    sn=$(openssl x509 -inform DER -in "$der" -noout -serial | sed 's/.*=//' | LC_ALL=C tr 'a-f' 'A-F' | sed 's/^0*//')
    subj=$(openssl x509 -inform DER -in "$der" -noout -subject -nameopt RFC2253,-esc_msb | sed -E 's/^subject= *//')
    iss=$(openssl x509 -inform DER -in "$der" -noout -issuer -nameopt RFC2253,-esc_msb | sed -E 's/^issuer= *//')
    echo "FP:$fp"
    for name in "$subj" "$iss"; do
        cn=$(printf '%s\n' "$name" | grep -oE "(^|,)CN=([^,\\\\]|\\\\.)*" | head -n1 | sed -E 's/^,?CN=//; s/\\(.)/\1/g' \
             | LC_ALL=C tr 'A-Z' 'a-z' | LC_ALL=C tr -cd 'a-z0-9')
        if [ -n "$cn" ]; then echo "SN:$sn:$cn"; fi
    done
    return 0
}

# Precompute keys for every unique root once
for der in "$DATA_DIR/unique_roots/"*.der; do
    cert_keys "$der" > "${der%.der}.keys"
done

mkdir -p "$OUT_DIR"
prev_keys=""

for list in "$TRUST_DIR"/ios_*.tsv; do
    ver=$(basename "$list" .tsv); ver=${ver#ios_}
    keys="$DATA_DIR/apple_$ver.keys"
    apple_keys "$list" > "$keys"

    archived=0
    case " $ARCHIVED_VERSIONS " in *" $ver "*) archived=1 ;; esac

    profile="$OUT_DIR/ios_$ver.mobileconfig"
    ver_num=$((10#$ver))
    cat > "$profile" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadType</key>
    <string>Configuration</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
    <key>PayloadIdentifier</key>
    <string>$IDENTIFIER$ver</string>
    <key>PayloadUUID</key>
    <string>$(uuidgen)</string>
    <key>PayloadDisplayName</key>
    <string>Root Certificate Update for iOS $ver_num</string>
    <key>PayloadDescription</key>
    <string>Google and Mozilla root certificates not already trusted by iOS $ver_num</string>
    <key>PayloadContent</key>
    <array>
EOF

    included=0
    skipped=0
    for der in "$DATA_DIR/unique_roots/"*.der; do
        ck="${der%.der}.keys"
        trusted=0
        if grep -qxFf "$ck" "$keys"; then
            trusted=1
            # Option B: archived lists must also be confirmed by the previous version
            if [ "$archived" = "1" ]; then
                if [ -z "$prev_keys" ] || ! grep -qxFf "$ck" "$prev_keys"; then
                    trusted=0
                fi
            fi
        fi
        # iOS 7 has no earlier list to confirm against, so its list is used as-is
        if [ "$archived" = "1" ] && [ -z "$prev_keys" ] && grep -qxFf "$ck" "$keys"; then
            trusted=1
        fi

        if [ "$trusted" = "1" ]; then
            skipped=$((skipped+1))
            continue
        fi
        included=$((included+1))

        cat >> "$profile" <<EOF
        <dict>
            <key>PayloadType</key>
            <string>com.apple.security.root</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
            <key>PayloadIdentifier</key>
            <string>$IDENTIFIER$ver.$(basename "$der")</string>
            <key>PayloadUUID</key>
            <string>$(uuidgen)</string>
            <key>PayloadDisplayName</key>
            <string>$(cert_display_name "$der")</string>
            <key>PayloadContent</key>
            <data>
$(base64 < "$der")
            </data>
        </dict>
EOF
    done

    cat >> "$profile" <<EOF
    </array>
</dict>
</plist>
EOF

    echo "iOS $ver_num: $included roots in profile, $skipped already trusted -> $profile"
    prev_keys="$keys"
done

echo "Done."
