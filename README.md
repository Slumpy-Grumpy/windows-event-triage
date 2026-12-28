# Windows Security Event Log Triage Tool

Load Windows security events and see which ones belong together. One failed logon means little. Nine failures, a success, a new administrator and a cleared log mean: investigate now.

## Try it

**Live page:** https://slumpy-grumpy.github.io/windows-event-triage/

Or download this repository and double-click `index.html`. There is nothing to install, and buttons load made-up data.

## Privacy

All the work happens in your browser. The page also tells the browser to block every outside connection, so it could not send your data even by mistake. Nothing is saved when you close it.

## Use your own events

1. Open Event Viewer as administrator, then Windows Logs, Security.
2. Choose Filter Current Log and enter `1102,4624,4625,4688,4720,4726,4728,4732`.
3. Choose Save Filtered Log File As, with CSV as the type, and open it in the tool.

If that gives you trouble, use PowerShell as administrator:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=1102,4624,4625,4688,4720,4726,4728,4732} -MaxEvents 5000 |
  Select-Object Id, @{n='TimeCreated';e={$_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')}}, ProviderName, MachineName, Message |
  Export-Csv "$HOME\Desktop\security-events.csv" -NoTypeInformation -Encoding utf8
```

Only use logs from systems you own or may investigate.

## The rules

| Finding | When |
| --- | --- |
| Repeated failed logons | 5 or more 4625 events for one account within 10 minutes |
| Possible password guessing followed by success | the same, then a 4624 for that account |
| New account granted privileges | 4720, then 4728 or 4732 adds the same account to a powerful group |
| Security audit log cleared | any 1102 |

It also explains 4688, 4726, 4104 and 7045.

You can change the number of failures and the time window. Every finding gives the reason, a harmless explanation and next steps.

## Tested on a real log

Six failed sign-ins were made on purpose on my own PC. The tool found all 6 among 1,310 real events and raised no other finding. [See the result](results/README.md).

## Samples

`samples/` holds six made-up logs, from a normal day that must raise nothing to a full attack.

## Limits

- An event number cannot show what someone intended. A finding is a reason to look, never proof.
- Windows must be set to English, because accounts are read from the event text.
- A missing event does not prove that nothing happened. It may not have been recorded.
- It does not replace a SIEM or endpoint protection.

## Ideas for later

Raw `.evtx` files, MITRE ATT&CK labels, Sysmon events, and a report to download.

## Tests

`node --test tests/tools.test.js` with Node 20 or newer. The tests cover the demos, broken files and the privacy settings.

Built as a learning project with an AI coding assistant. The idea comes from [a video by The Social Dork](https://www.youtube.com/watch?v=nuYT-fZgAVk).
