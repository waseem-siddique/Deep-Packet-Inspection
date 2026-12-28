from setuptools import find_packages, setup

with open("README.md", "r", encoding="utf-8") as handle:
    long_description = handle.read()

setup(
    name="deep-packet-inspection",
    version="2.0.0",
    author="Mohammed Waseem Siddique",
    description="Deep Packet Inspection Engine with real-time threat detection",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/waseem-siddique/deep-packet-inspection",
    packages=find_packages(exclude=["tests", "tests.*"]),
    py_modules=["main"],
    include_package_data=False,
    package_data={
        "dpi.dashboard": ["templates/*.html"],
        "dpi.detection": ["*.yaml"],
    },
    python_requires=">=3.8",
    install_requires=[
        "scapy>=2.5.0,<3",
        "flask>=3.0.0",
        "flask-socketio>=5.3.0",
        # simple-websocket 1.3+ uses PEP 604 annotations evaluated at runtime,
        # which fail on Python < 3.10 despite its declared >=3.6 support.
        "simple-websocket>=0.10.0,<1.3; python_version < '3.10'",
        "pyyaml>=6.0",
        "waitress>=2.4.0",
    ],
    extras_require={
        "geoip": ["geoip2>=4.8.0"],
        "dashboard": ["flask-socketio>=5.3.0"],
        "api": ["waitress>=2.4.0"],
        "dev": [
            "geoip2>=4.8.0",
            "pytest>=8.0.0",
            "pytest-cov>=4.1.0",
            "flake8>=6.0.0",
            "black>=24.0.0",
            "isort>=5.13.0",
            "build>=1.0.0",
        ],
        "full": [
            "geoip2>=4.8.0",
            "flask-socketio>=5.3.0",
            "waitress>=2.4.0",
            "pytest>=8.0.0",
            "pytest-cov>=4.1.0",
            "flake8>=6.0.0",
            "black>=24.0.0",
            "isort>=5.13.0",
            "build>=1.0.0",
        ],
    },
    entry_points={"console_scripts": ["dpi=main:main"]},
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Topic :: Security",
        "Topic :: System :: Networking :: Monitoring",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
    ],
    zip_safe=False,
)
