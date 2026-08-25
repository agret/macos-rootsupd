#!/bin/bash
set -e

DATA_DIR="data"
mkdir -p "$DATA_DIR"

count_mozilla=0
count_google=0

PROFILE="$DATA_DIR/custom-roots.mobileconfig"
UUID="11345578-1224-1224-1334-125856189ABC"   # stable UUID
IDENTIFIER="com.rootcerts.updater"          # stable identifier

echo "Generating mobileconfig..."

# Start profile
cat > "$PROFILE" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadType</key>
    <string>Configuration</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
    <key>PayloadIdentifier</key>
    <string>$IDENTIFIER</string>
    <key>PayloadUUID</key>
    <string>$UUID</string>
    <key>PayloadDisplayName</key>
    <string>Google and Mozilla Root Certificates</string>
    <key>PayloadContent</key>
    <array>
EOF


############################################
# 1. Mozilla Root Store (PEM-only)
############################################

MOZ_URL="https://ccadb.my.salesforce-sites.com/mozilla/IncludedRootCertificateReportPEMCSV"

echo "Downloading Mozilla root store..."
curl -k -s "$MOZ_URL" -o "$DATA_DIR/mozilla.csv"

echo "Extracting PEM certificates from Mozilla CSV..."

cd "$DATA_DIR"

rm mozilla_*.pem || true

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
curl -k -s "$CHR_URL" -o "data/chrome-certs.txt"


echo "Extracting PEM certificates from Google Chrome certs..."

rm chrome_*.pem || true

cd "$DATA_DIR"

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

for pem in "$DATA_DIR"/mozilla_*.pem "$DATA_DIR"/chrome_*.pem; do
    der="${pem%.pem}.der"
    openssl x509 -inform PEM -outform DER -in "$pem" -out "$der"

    fp=$(shasum -a 256 "$der" | awk '{print $1}')
    total_count=$((total_count+1))

    if grep -q "$fp" "$FINGERPRINTS"; then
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
echo "Unique certificates: $(wc -l < "$FINGERPRINTS")"


for der in "$DATA_DIR/unique_roots/"*.der; do
    b64=$(base64 < "$der")
    PAYLOAD_UUID=$(uuidgen)

    cat >> "$PROFILE" <<EOF
        <dict>
            <key>PayloadType</key>
            <string>com.apple.security.root</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
            <key>PayloadIdentifier</key>
            <string>$IDENTIFIER.$(basename "$der")</string>
            <key>PayloadUUID</key>
            <string>$PAYLOAD_UUID</string>
            <key>PayloadDisplayName</key>
            <string>$(basename "$der")</string>
            <key>PayloadContent</key>
            <data>
$b64
            </data>
        </dict>
EOF
done



cat >> "$PROFILE" <<EOF
    </array>
</dict>
</plist>
EOF

echo ""
echo "============= Installing mobileconfig ============="
echo "Please enter your user password below if prompted"
echo "==================================================="

sudo profiles install -type configuration -path "$PROFILE"



echo "Done."
