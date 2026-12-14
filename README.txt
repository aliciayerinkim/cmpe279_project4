CMPE 279 Project 4 - Mini ZAP (BFS web spider + reflected-XSS form probe)
========================================================================

FILES
  crawler.py          the crawler (Python 3, standard library only - no pip needed)
  dvwa_input.txt      example input file (edit the IP + seeds for your DVWA)
  sample_crawled.txt  example output from a local test site (shows the format)
  sample_forms.txt    example output from a local test site (shows the format)

HOW IT WORKS
  - Breadth-first crawl using a queue (deque).
  - A link is followed only if it (1) has the same domain as a seed, or
    (2) is a relative path. External-domain links are listed but not crawled.
  - crawled.txt : each crawled URL on a line, then a line with all its hrefs.
  - For every page that has an HTML <form>, the URL is written to forms.txt,
    a canary XSS payload is sent using the form's own method (GET/POST) and
    action, the response is echoed, and a verdict line is written:
        The above URL has reflected XSS vulnerability
        The above URL has no reflected XSS vulnerability
  - logout links are skipped so the crawler does not end its own DVWA session.

RUN IT ON DVWA
  1. Start DVWA and log in (admin / password). Set the security level you want
     to test (DVWA_Security page). "low" shows the reflected XSS clearly.

  2. Get your session cookie: in the browser dev tools (Application/Storage ->
     Cookies, or the Network tab), copy the values of
         PHPSESSID   and   security
     Build one cookie string, e.g.
         PHPSESSID=0123abcd6789ef...; security=low

  3. Edit dvwa_input.txt so the IP matches your DVWA (first line = page limit,
     the rest = seed URLs). Example seeds for the key vulnerabilities:
         http://<DVWA-IP>/DVWA/vulnerabilities/xss_r/   (reflected XSS)
         http://<DVWA-IP>/DVWA/vulnerabilities/exec/    (command injection)
         http://<DVWA-IP>/DVWA/vulnerabilities/sqli/    (SQL injection)

  4. Run:
         python3 crawler.py dvwa_input.txt "PHPSESSID=...; security=low"

     (You can also set the cookie with an environment variable instead:
         CRAWLER_COOKIE="PHPSESSID=...; security=low" python3 crawler.py dvwa_input.txt )

  5. This produces crawled.txt and forms.txt in the current directory.
     Submit crawler.py, crawled.txt and forms.txt by email.

NOTE
  - crawled.txt lists each page's href values exactly as they appear in the
    HTML (relative or absolute), one page after another.
  - The XSS canary is <script>alert('xss_canary_279')</script>. If it comes
    back in the response un-escaped, the form is flagged as vulnerable.
