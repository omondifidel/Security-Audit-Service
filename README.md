# Pwned Password Checker | Security Audit Tool

A privacy-focused security utility that allows users to audit their passwords against billions of leaked credentials. By leveraging the **Have I Been Pwned API**, this tool identifies "pwned" passwords while maintaining 100% user anonymity through cryptographic hashing.

## 🛡️ Privacy First (k-Anonymity)

Security is at the core of this project. Unlike standard API calls, this tool uses **k-Anonymity**:
1. Your password is converted into a **SHA-1 Hash** locally.
2. Only the **first 5 characters** of the hash are sent to the API.
3. The API returns a list of all leaked hashes starting with those 5 characters.
4. The tool locally compares your full hash against the list.
**Your actual password is never sent over the network.**

## ✨ Key Features

* **Real-time Security Auditing**: Instantly verify if a password has appeared in known data breaches.
* **REST API Integration**: Connects to the comprehensive *Have I Been Pwned* database.
* **Secure Hashing**: Implements Python's `hashlib` for local SHA-1 generation.
* **Command Line Interface (CLI)**: Fast, lightweight, and easy to use for quick audits.

## 🛠️ Technical Stack

* **Language**: Python 3.x
* **API**: Have I Been Pwned (HIBP)
* **Libraries**: `requests` (for API calls), `hashlib` (for secure hashing), `sys`

## 📂 Project Structure

```text
├── server.py            # Main logic for hashing and API communication
├── requirement.txt      # Project dependencies (Requests)
└── README.md            # Documentation
