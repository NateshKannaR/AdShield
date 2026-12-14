# Third-Party Notices & Attributions

## Filter Lists & Subscriptions (Runtime Downloads / Bundled Fallback)
- **AdAway Default Hosts** ([adaway.org/hosts.txt](https://adaway.org/hosts.txt)): Kicelo, Dominik Schuermann, and contributors, licensed under [CC BY 3.0](https://creativecommons.org/licenses/by/3.0/). Bundled fallback snapshot in `app/src/main/assets/hosts.txt`.
- **StevenBlack Unified Hosts** ([github.com/StevenBlack/hosts](https://github.com/StevenBlack/hosts)): Steven Black and contributors, licensed under the [MIT License](https://github.com/StevenBlack/hosts/blob/master/license.txt). Optional runtime download.
- **OISD Small** ([oisd.nl](https://oisd.nl)): Stephan van Ruth, optional runtime download (`https://small.oisd.nl/`).
- **HaGeZi DNS Blocklists (Multi Light, Multi Pro, TIF Mini)** ([github.com/hagezi/dns-blocklists](https://github.com/hagezi/dns-blocklists)): Gerd Zipfel (HaGeZi), licensed under [GPLv3](https://github.com/hagezi/dns-blocklists/blob/main/LICENSE). Optional runtime downloads; no snapshot bundled in APK.
- **EasyList & EasyPrivacy** ([easylist.to](https://easylist.to)): EasyList contributors, dual-licensed under [GPLv3](https://www.gnu.org/licenses/gpl-3.0.txt) and [CC BY-SA 3.0](https://creativecommons.org/licenses/by-sa/3.0/). Optional runtime downloads used strictly for Layer 4 Private Browser filtering.

## Software Libraries & Tooling
- **AndroidX Room & WorkManager**, **Material Components for Android**, **Gradle Wrapper**, and **Android Core Library Desugaring**: [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0).
- **JUnit 4** (`testImplementation`): [Eclipse Public License 1.0](https://www.eclipse.org/legal/epl-v10.html).
- **OSV API** (`tools/audit.py`): Development-only vulnerability scan of public Maven coordinates. Not included in the Android APK.
