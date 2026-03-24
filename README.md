# PII Guard App

A Flask-based web application for detecting and masking Personally Identifiable Information (PII) in text and CSV files, with a focus on Indian identification documents.

## Features

- **PII Detection**: Identifies various types of PII including:
  - Phone numbers
  - Aadhaar numbers
  - PAN card numbers
  - Email addresses
  - Names
  - Voter ID numbers
  - Driving license numbers
  - Passport numbers

- **Data Masking**: Automatically masks detected PII to protect sensitive information
- **File Support**: Processes both plain text and CSV files
- **Web Interface**: User-friendly web application for uploading and processing files
- **Selective Processing**: Choose which types of PII to detect and mask

## Installation

1. Clone the repository:
   ```bash
   git clone <repository-url>
   cd pii
   ```

2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Usage

1. Run the application:
   ```bash
   python app.py
   ```

2. Open your browser and navigate to `http://localhost:5000`

3. Upload a file (text or CSV) and select the PII types to process

4. View the masked content and processing report

## API Endpoints

- `GET /`: Home page with file upload form
- `POST /process`: Process uploaded file and return masked content with report

## Project Structure

- `app.py`: Main Flask application
- `piiproj.py`: PII detection and masking logic
- `templates/`: HTML templates for the web interface
- `samples/`: Sample files for testing
- `requirements.txt`: Python dependencies

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Submit a pull request

## License

This project is licensed under the MIT License.