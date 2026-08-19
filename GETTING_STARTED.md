# Getting Started with ELKA VBAN TestingTool

## First run on one PC

1. Start VoiceMeeter or Matrix and enable the VBAN stream you want to check.
2. Start `ELKA.VBAN.TestingTool.App.exe` as administrator.
3. Confirm that the header reports the VBAN monitor as active.
4. Select **SCAN STREAMS**.
5. Begin in **VBAN DIAGNOSIS > DIAGNOSIS**.

The diagnosis list pairs real recently observed traffic with the closest VoiceMeeter configuration row. Read the evidence before selecting **FIX**. A fix can correct the exact name, sender IP, destination port, or enabled state presented by that card; it does not apply unrelated changes.

If traffic does not appear, check these basics:

- VBAN is enabled in the sending application.
- The sender targets this PC's current IPv4 address.
- The receiver uses the same destination UDP port.
- The stream is actively producing traffic.
- ELKA is elevated so packet monitoring can run.
- Windows Firewall does not contain a relevant explicit block rule.

## Inspect the exact traffic

Open **VBAN IN**, **VBAN OUT**, or **ALL TRAFFIC**.

- The destination port is the important configured VBAN port.
- The source port is chosen by the sender and may be a high, unfamiliar number.
- Stream names display spaces as dots so leading and trailing spaces can be seen.
- A rising packet total and changing frame counter show continuing traffic.

## Check a VoiceMeeter row

1. Open **VOICEMEETER IN** or **VOICEMEETER OUT**.
2. Select one row; the list keeps its selection while live values refresh.
3. Choose **EDIT SELECTED INPUT/OUTPUT** to change confirmed VoiceMeeter settings.
4. Choose **DIAGNOSE SELECTED** for routing, ICMP, packet, firewall, and paired-path evidence.
5. Use **COPY REPORT** to copy a diagnostic report for support or comparison.

For an incoming row, `IP FROM` is the allowed/expected sender address. For an outgoing row, `IP TO` is the destination address. Both ends must use the same exact stream name and destination UDP port.

## Pair two PCs

Repeat these steps on both PCs:

1. Run the same TestingTool release as administrator.
2. Open **TWO-PC TEST**.
3. Select **OPEN PEER FIREWALL**. This permits the app's local-subnet peer channel on UDP 6998.
4. Wait for discovery, then select **PAIR**.
5. Compare the verification code displayed on both PCs.
6. If it matches, select **CONFIRM CODE** on both PCs.
7. Run the real VBAN stream and select **TEST LINK**.

The test does not send audio. It asks both apps to observe the existing stream in the same five-second window. A confirmed receiver observation proves the stream crossed from the sender's capture point to the receiver's capture point. If only the sender sees it, the reported gap is between those points; investigate the sender route/NIC, intervening network, receiver firewall, and exact receiving name/port/interface.

## Result wording that often causes confusion

- **Remote receipt not confirmed** during a one-PC stage means UDP itself provides no acknowledgement. It is not a failure.
- **Receipt confirmed** after the paired stage supersedes that limitation because both PCs observed the matching stream.
- Different packet totals on the two PCs can be normal because independent capture windows are not packet-perfectly synchronized.
- Ping or trace timeout is not proof of a VBAN failure.
- A discovered device without full identity fields may be a real sender that does not answer VBAN service identity requests.

See `docs/FUNCTION_REFERENCE.md` for every page, action, and data field.
