# Test on a real Windows log

28 December 2026. This was the real Security log from my own Windows PC, not made-up data.

## What was done

1. Made 6 failed sign-ins on purpose, one second apart, for a user that does not exist (`fakeuser`).
2. Exported the Security log with the PowerShell command from the main README.
3. Ran the tool's rules on the file with the default settings.

## What the tool said

| | |
| --- | --- |
| Events read | 1,310, covering about 5 days |
| Successful logons (4624) | 1,290 |
| New processes (4688) | 14 |
| Failed logons (4625) | 6 |
| Findings | 1 |

The one finding was **Repeated failed logons**, medium priority. It listed all 6 attempts and named the right account. Nothing else in the log raised a finding.

## Try it yourself

On your own PC, run this 6 times in Command Prompt and type any wrong password. The user is not real, so no account can be locked.

```
runas /user:fakeuser cmd
```

Then export the log and open it in the tool.

## What this does not show

- It is one PC and one simple pattern. Slow guessing, or one password tried on many accounts, was not tested.
- The rules were run directly on the file with Node, using the same code as the web page.

The log is not included, because it holds private details. The test was done with the help of an AI assistant.
