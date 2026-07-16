# Third-party notices

RedactDesk integrates upstream projects as separately installed dependencies. Their code is not relicensed by this repository.

## Presidio

Repository: https://github.com/data-privacy-stack/presidio  
Pinned commit: 517d13eee659794ed3a55d188752d014be574c2a  
License: MIT

Presidio expressly cannot guarantee detection of every sensitive item. RedactDesk therefore requires human review and release inspection.

## Docling

Repository: https://github.com/docling-project/docling  
Pinned commit: e548307e8d32bb197c787b1f2998a87bafbc743b  
Code license: MIT

Individual models used with Docling may have different licenses. Review model licenses before commercial deployment.

## PaddleOCR

Repository: https://github.com/PaddlePaddle/PaddleOCR  
Pinned commit: 211989f046cc1878460f9e65574690c00a127a1a  
License: Apache License 2.0

Retain applicable upstream LICENSE and NOTICE materials in distributions.

## Supporting libraries

The core application also uses pdfplumber, pypdfium2, Pillow, FastAPI, Pydantic, and aiosqlite. Generate a complete software bill of materials from the final production image before distribution.

This file is an engineering attribution record, not legal advice.
