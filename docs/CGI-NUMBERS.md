# CGI numbers: what this machine's client says, and why ours differ

The installed client ships its own name -> number table:

```
%APPDATA%\Tencent\xwechat\net\host\cgi-mapping_*.xml      (15 files across net\ and net_1\, same content)
%APPDATA%\Tencent\xwechat\net_1\host\cgi-mapping_*.xml
```

Its shape is `<cgi reqid="N" respid="1000000000 + N" ...>name</cgi>` - 248 entries,
and the `respid = 1e9 + reqid` rule matches what this project already assumed.

`scripts\cgi-table.ps1` prints it and compares it with the numbers this project
sends. On 2026-12-11 that comparison read:

| call | ours | this client |
| --- | --- | --- |
| `getloginqrcode` | 502 | **232** |
| `checkloginqrcode` | 503 | **233** |
| `secmanualauth` | 282 | **433** |
| `secautoauth` | 763 | **434** |
| `newsync` | 138 | **121** |
| `newsendmsg` | 522 | **237** |
| `uploadmsgimg` | 110 | **9** |
| `uploadvideo` | 149 | **39** |
| `uploadvoice` | 127 | **19** |
| `pushloginurl` | 654 | **247** |

and `getcdndns`, `contactsync`, `initcontact`, `getcontact`,
`getchatroommemberdetail`, `extdeviceuploadlaninfo` are not in its table at all
(by those names: `initcontact` may be its `newinit`, and it has no `dns`, `logout`
or `lan` entry either).

## Why none of that breaks anything

The service routes on the **URL path**, not on the header number. That was checked
live: requesting `getloginqrcode` with header numbers 502, 232, 999 and 1 each
returned a real challenge, and every reply came back labelled 502. So a number only
has to be in the historical table the service recognises - ours are, taken from the
reference implementation - and the path is what actually selects the CGI.

Recorded here because it is exactly the kind of mismatch that looks fatal: the
client's own files disagree with the code, and neither is wrong.
