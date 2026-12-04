# macos-rootsupd
This script pulls the list of Mozilla & Google Chrome trusted certificate authorities and updates the root certificates on MacOS
Original Mozilla certs downloader script created by Earle F. Philhower, III and released to the public domain.

August 2026 - Rewrote in bash script instead of python

Tested on MacOS High Sierra, all certs in the Mozilla repo are duplicated in Google Chrome (no uniques from Google) but Mozilla have a bunch more trusted

mac-cert-updater.sh - Downloads the root certs and imports into the "System" keychain
mac-cert-updater_mobileconfig.sh - Downloads updated root certs and creates a .mobileconfig device management profile with the certs to imports into "System Roots" and then automatically imports the profile

From what I read online both "System" and "System Roots" should act identical for trusted root verification, mobileconfig might be cleaner since it leaves your system alone and you can revert it by just deleting the profile from System Settings

I have also uploaded the output .mobileconfig from my run in case the script breaks again or you want to easily install it on a system without having to download/run scripts

As I only update this script occasionally it might be broken due to URLs changing, the previous python script was pulling from an outdated Mozilla URL

This script is licensed under public domain, do what you will with it.
## iOS profiles

ios_cert_updater_mobileconfig.sh - Downloads the same Mozilla & Google Chrome root lists, then builds one .mobileconfig per iOS major version in `ios-profiles/` (e.g. `ios-profiles/ios_09.mobileconfig`). Each profile only contains the roots that version of iOS doesn't already trust, so you get fewer certificates to install and enable.

Pick the profile matching the device's major iOS version. Each one is built against the earliest trust list Apple published for that version, so it covers every point release (e.g. `ios_12.mobileconfig` covers 12.0 through 12.5.x).

### Installing on an iPhone / iPad

1. Get the .mobileconfig onto the device (AirDrop, email it, or open it in Safari).
2. Settings > Profile Downloaded > Install. The profile is unsigned so it shows as "Not Verified" - that's expected.
3. **Turn on trust for each certificate:** since iOS 10.3, root certificates installed by a profile are NOT trusted for websites until you enable them in Settings > General > About > Certificate Trust Settings. Each certificate has its own toggle. Until a toggle is on, that certificate does nothing for HTTPS.
4. To remove everything, delete the profile under Settings > General > VPN & Device Management (Settings > General > Profiles on older iOS).

On iOS before 10.3 there is no Certificate Trust Settings screen; the roots are trusted as soon as the profile is installed.

### Apple trust lists (`apple-trust-stores/`)

`apple-trust-stores/ios_XX.tsv` are Apple's published trusted root lists, one per iOS major version, saved as tab-separated files (Trusted, Always Ask and Blocked sections). `apple-trust-stores/sources.tsv` lists the Apple support page, trust store version and row counts for each.

- iOS 12 and later use the list for the .0 release.
- For iOS 11 and earlier Apple only published one list per major version, covering its newest point release (e.g. iOS 9 = trust store 2015111600, around 9.2). To avoid assuming a 9.0 device has a root that was only added in 9.2, a root only counts as "already trusted" on iOS 6-11 if the previous version's list also has it. iOS 7 is the 7.1.2 list (Apple never published a 7.0 list).
- iOS 5 and 6 share one combined list from Apple, in a different format (OpenSSL text dumps, no fingerprints, no Always Ask/Blocked sections). It's saved as both `ios_05.tsv` and `ios_06.tsv`, and iOS 5 has no earlier list to check against so it's used as-is.
- Roots are matched by SHA-256 fingerprint where Apple lists one (iOS 10+), otherwise by serial number + certificate name. A root reissued with the same key but a new serial (e.g. GTS Root R1) won't match and gets included even though the device would already accept it - harmless, just an extra toggle.

These lists don't change for past iOS versions. When a new major iOS version comes out, add its list as a new `ios_XX.tsv` in the same format.

### Settings

All three scripts (mac-cert-updater.sh and both mobileconfig scripts) have these at the top:

- `SKIP_DISTRUSTED=1` - skip roots Mozilla has set a "Distrust for TLS After Date" on. A root installed by a profile has no distrust date, so it would be trusted indefinitely. Set to 0 to include them.
- `SKIP_EMAIL_ONLY=0` - set to 1 to skip roots Mozilla only trusts for email (S/MIME), unless Chrome also trusts them for websites.

Downloads are tried with normal TLS verification first and only fall back to `curl -k` if that fails (e.g. old macOS missing the roots needed to verify the download servers).
