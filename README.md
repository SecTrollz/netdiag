# netdiag
Network Dagnostics

***currently only supports termux tested on android 16****


netdiag.sh

Figures out why one https URL won't load on your phone. Termux. No root. Doesn't need it.

Run it:

    ./netdiag.sh https://the/url https://the/pac-or-file

Or just run it and it asks. Blank PAC = skip.

What it does: asks DNS six ways (plain, TCP, device resolver, DoH) so nobody gets to say "the resolver lied." Hits every IP it finds on 443, and on 80 if 443 is dead. Does the TLS handshake with your SNI, no SNI, and a fake SNI. Pins curl to each IP. Evaluates the PAC, then tests every proxy it spits out against your URL AND example.com, so "your internet is just down" is off the table.

At the end it names the first layer that broke. DNS, then TCP, then TLS, then HTTP, then PAC. Not "maybe." An answer.

If system DNS says 0.0.0.0 and everything else says a real IP, something on your own phone is blocking it. Not the server.

What it can't do: tell you WHO is dropping packets. Carrier, router, or the server. One phone, one network. Want that answer, run it on a second network. Traceroute silence proves nothing. PAC runs on your phone, so IP-based rules are about your phone only.

Output lands in ~/network-forensics/<timestamp>/ (report.txt, evidence.json, proxy.pac).

Free proxy PAC = strangers reading your traffic. Don't pull anything you trust through one.
