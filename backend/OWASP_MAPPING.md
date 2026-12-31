\# ThreatScope – OWASP Security Check Mapping



\*\*Reference versions:\*\* OWASP WSTG Latest and OWASP ASVS 5.0.



| ThreatScope check | WSTG reference | ASVS 5.0 reference | Assessment |

|---|---|---|---|

| HTTPS / HSTS | WSTG-CONF-06 | V3.4.1 | Checks HTTPS usage and HSTS presence. |

| Content Security Policy | WSTG-CONF-12 | V3.4.3 | Checks for an enforced CSP header. |

| X-Content-Type-Options | WSTG-CONF-12 | V3.4.4 | Checks for `nosniff`. |

| Frame protection | WSTG-CLNT-08 | V3.4.6 | Checks X-Frame-Options and CSP frame-ancestors. |

| Cookie security | WSTG-SESS-02 | V3.3.1, V3.3.2, V3.3.4 | Checks Secure, SameSite and HttpOnly attributes. |

| Redirect handling | Supporting scanner check | No direct mapping claimed | Detects redirect loops, excessive redirects and HTTPS downgrade. |

| URL reputation | Threat intelligence check | No direct mapping claimed | Uses URLhaus reputation information. |



\## Mapping limitations



\- Header presence does not prove that the complete security policy is correctly configured.

\- CSP is checked for presence, not full policy effectiveness.

\- ASVS V3.4.6 specifically requires CSP `frame-ancestors`. X-Frame-Options alone does not satisfy this requirement.

\- HttpOnly should be evaluated according to cookie purpose; not every cookie necessarily requires it.

\- HSTS should only be assessed on HTTPS responses.

\- Redirect and URL reputation checks are supporting checks, not direct OWASP compliance claims.



\## Test outcome definitions



\- \*\*Pass:\*\* The observed security configuration meets the check's implemented condition.

\- \*\*Warning:\*\* A missing, weak or potentially insecure configuration is observed.

\- \*\*Fail:\*\* A defined security condition is explicitly violated.

\- \*\*Unavailable:\*\* The check cannot be completed because of network, timeout or provider errors.

\- \*\*Observed / Not observed:\*\* Information was collected, but no security conclusion is implied.



\## References



\- OWASP WSTG: https://wstg.owasp.org/

\- OWASP ASVS 5.0: https://github.com/OWASP/ASVS/tree/master/5.0

\- WSTG HSTS: https://wstg.owasp.org/latest/06-Configuration\_and\_Deployment\_Management/06-HTTP\_Strict\_Transport\_Security/

\- WSTG Browser Security Controls: https://wstg.owasp.org/latest/06-Configuration\_and\_Deployment\_Management/12-Additional\_Browser\_Security\_Controls/

\- WSTG Cookie Attributes: https://wstg.owasp.org/latest/10-Session\_Management/02-Cookies\_Attributes/

\- WSTG Clickjacking: https://wstg.owasp.org/latest/15-Client-side/08-Clickjacking/



