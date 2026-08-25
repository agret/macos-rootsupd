# macos-rootsupd
This script pulls the list of Mozilla & Google Chrome trusted certificate authorities and updates the root certificates on MacOS

August 2026 - Rewrote in bash script instead of python

Tested on MacOS High Sierra, all certs in the Mozilla repo are duplicated in Google Chrome (no uniques from Google) but Mozilla have a bunch more trusted

mac-cert-updater.sh - Downloads the root certs and imports into the "System" keychain
mac-cert-updater_mobileconfig.sh - Downloads updated root certs and creates a .mobileconfig device management profile with the certs to imports into "System Roots" and then automatically imports the profile

From what I read online both "System" and "System Roots" should act identical for trusted root verification, mobileconfig might be cleaner since it leaves your system alone and you can revert it by just deleting the profile from System Settings

I have also uploaded the output .mobileconfig from my run in case the script breaks again or you want to easily install it on a system without having to download/run scripts

As I only update this script occasionally it might be broken due to URLs changing, the previous python script was pulling from an outdated Mozilla URL

This script is licensed under public domain, do what you will with it.