from setuptools import setup

setup(
    name="code404scanner",
    version="1.0.0",
    author="ERROR 404",
    author_email="unknownerror404k@gmail.com",
    description="404 SCANNER - smart network scanner (Nmap front-end + extras)",
    long_description="A friendly GUI network scanner: type a domain/IP/subnet, pick a preset "
                     "(Quick / Stealth / Full / Aggressive / Vuln / UDP / Ping sweep), click SCAN. "
                     "It resolves the domain, runs Nmap, retries with -Pn when a host blocks ping, "
                     "and shows raw Nmap output next to clean parsed results with plain-English "
                     "port explanations. Adds DNS records, HTTP probe, TLS certificate, banner "
                     "grab and WHOIS. Works without Nmap too (built-in Python scanner).",
    url="https://github.com/unknownerror404k/404scanner",
    py_modules=["code404scanner"],
    install_requires=[],
    entry_points={
        "console_scripts": [
            "404scanner=code404scanner:main",
        ],
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Topic :: Security",
        "Topic :: Utilities",
    ],
    python_requires=">=3.8",
)
