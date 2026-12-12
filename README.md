# Reflected XSS Security Advisory

**CVE:** CVE-2026-150435  
**VulDB ID:** VDB-456770  
**Vulnerability:** Reflected Cross-Site Scripting (XSS)  
**Affected software:** modified eCommerce Shopsoftware  
**Researcher:** Rodrigo da Silva Pinheiro (Sn0k7)

## Overview

This repository contains the security advisory and proof-of-concept evidence for CVE-2026-150435, a Reflected Cross-Site Scripting (XSS) vulnerability identified in the `error` parameter of `/admin/modules.php` when `set=payment` is specified.

The vulnerability was reproduced in an authorized laboratory environment running modified eCommerce Shopsoftware v3.3.0 rev 16825.

## Security Advisory

[Read the full Security Advisory](Reflected_XSS_Security_Advisory.md)

## Evidence

Proof-of-concept screenshots and supporting technical evidence are available in the [evidence](evidence/) directory.

## Disclosure Status

The vulnerability has been publicly disclosed and registered as CVE-2026-150435 (VDB-456770).

According to VulDB, the vendor was contacted but did not respond. No official remediation has been confirmed.

## Researcher

**Rodrigo da Silva Pinheiro**  
Security Researcher | Sn0k7

[GitHub Profile](https://github.com/RodrigoSPinheiro)

## Disclaimer

All testing was conducted in an authorized laboratory environment. The complete scope of affected versions and the equivalence of the tested installation to the official distribution have not been independently verified.
