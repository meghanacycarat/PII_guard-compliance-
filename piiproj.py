# pii_engine.py
import re
import hashlib
import csv
import io
from collections import Counter

def find_phone_numbers(text):
    if not isinstance(text, str):
        return []
    patterns = [
        r'\+91\s?-?\s?[6-9]\d{3}\s?-?\s?\d{5}',  # +91 9876 54321
        r'[6-9]\d{3}\s?-?\s?\d{5}',              # 9876-54321
        r'[6-9]\d{9}'                            # 9876543210
    ]
    return [(match, 'PHONE_NUMBER') for pattern in patterns for match in re.findall(pattern, text)]

def find_aadhaar_numbers(text):
    if not isinstance(text, str):
        return []
    pattern = r'\b\d{4}\s?-?\s?\d{4}\s?-?\s?\d{4}\b'
    return [(match, 'AADHAAR') for match in re.findall(pattern, text)]

def find_pan_numbers(text):
    if not isinstance(text, str):
        return []
    pattern = r'[A-Z]{5}\d{4}[A-Z]{1}'
    return [(match, 'PAN') for match in re.findall(pattern, text)]

def find_emails(text):
    if not isinstance(text, str):
        return []
    pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
    return [(match, 'EMAIL') for match in re.findall(pattern, text)]

def find_names(text):
    if not isinstance(text, str):
        return []
    # Simple name pattern - can be improved
    pattern = r'\b[A-Z][a-z]+ [A-Z][a-z]+\b'
    return [(match, 'NAME') for match in re.findall(pattern, text)]

def find_voter_id_numbers(text):
    if not isinstance(text, str):
        return []
    pattern = r'\b[A-Z]{3}\d{7}\b'
    return [(match, 'VOTER_ID') for match in re.findall(pattern, text)]

def find_driving_license_numbers(text):
    if not isinstance(text, str):
        return []
    # General pattern for formats like MH-14-2011-1234567 or KA-05-2020123
    pattern = r'\b[A-Z]{2}[-\s]?\d{2}[-\s]?(?:[A-Z0-9]){4,11}\b'
    return [(match, 'DRIVING_LICENSE') for match in re.findall(pattern, text)]

def find_passport_numbers(text):
    if not isinstance(text, str):
        return []
    # Pattern for Indian passports: A-Z followed by 7 digits
    pattern = r'\b[A-Z]\d{7}\b'
    return [(match, 'PASSPORT') for match in re.findall(pattern, text)]


# Main detection function that uses all the above
def detect_pii(text, selected_types=None):
    if selected_types is None:
        selected_types = ['AADHAAR', 'PAN', 'EMAIL', 'PHONE_NUMBER', 'NAME', 'VOTER_ID', 'DRIVING_LICENSE', 'PASSPORT']
    
    all_pii = []
    
    if 'PHONE_NUMBER' in selected_types:
        all_pii.extend(find_phone_numbers(text))
    if 'AADHAAR' in selected_types:
        all_pii.extend(find_aadhaar_numbers(text))
    if 'PAN' in selected_types:
        all_pii.extend(find_pan_numbers(text))
    if 'EMAIL' in selected_types:
        all_pii.extend(find_emails(text))
    if 'NAME' in selected_types:
        all_pii.extend(find_names(text))
    if 'VOTER_ID' in selected_types:
        all_pii.extend(find_voter_id_numbers(text))
    if 'DRIVING_LICENSE' in selected_types:
        all_pii.extend(find_driving_license_numbers(text))
    if 'PASSPORT' in selected_types:
        all_pii.extend(find_passport_numbers(text))
    
    return all_pii



def mask_phone_number(phone):
    # Keep last 3 digits, mask the rest. +91 XXXXXXX321
    return re.sub(r'\d', 'X', phone[:-3]) + phone[-3:]

def mask_aadhaar(aadhaar):
    # Keep first 4 and last 4 digits. 1234 XXXXXX 5678
    cleaned = re.sub(r'[\s-]', '', aadhaar)
    if len(cleaned) == 12:
        return cleaned[:4] + 'XXXXXX' + cleaned[-4:]
    else:
        return 'XXXX-XXXX-XXXX' # Fallback

def mask_pan(pan):
    # Show first 2 and last 3 characters. ABXXX1234X
    return pan[:2] + 'XXX' + pan[5:]

def mask_email(email):
    # Show first 3 characters and domain. abcXXX@domain.com
    username, domain = email.split('@')
    return username[:3] + 'XXX' + '@' + domain

def mask_name(name):
    # Mask last name. John XXX
    parts = name.split()
    if len(parts) >= 2:
        return parts[0] + ' ' + 'XXX'
    else:
        return 'XXX'

def mask_voter_id(voter_id):
    # Show first 3 and last 3 characters. ABCXXXX567
    return voter_id[:3] + 'XXXX' + voter_id[7:]

def mask_driving_license(dl):
    # Show first 5 and last 4 characters. KA-01-XXXX-4567
    if len(dl) > 9:
        return dl[:5] + 'X' * (len(dl) - 9) + dl[-4:]
    return 'XX-XX-XXXX-XXXX' # Fallback

def mask_passport(passport):
    # Show first letter and last 3 digits. AXXXX567
    return passport[0] + 'XXXX' + passport[5:]


def deidentify_text(text, pii_list):
    # Replace each found PII value with its masked version
    output_text = text
    for (value, pii_type) in pii_list:
        if pii_type == 'PHONE_NUMBER':
            output_text = output_text.replace(value, mask_phone_number(value))
        elif pii_type == 'AADHAAR':
            output_text = output_text.replace(value, mask_aadhaar(value))
        elif pii_type == 'PAN':
            output_text = output_text.replace(value, mask_pan(value))
        elif pii_type == 'EMAIL':
            output_text = output_text.replace(value, mask_email(value))
        elif pii_type == 'NAME':
            output_text = output_text.replace(value, mask_name(value))
        elif pii_type == 'VOTER_ID':
            output_text = output_text.replace(value, mask_voter_id(value))
        elif pii_type == 'DRIVING_LICENSE':
            output_text = output_text.replace(value, mask_driving_license(value))
        elif pii_type == 'PASSPORT':
            output_text = output_text.replace(value, mask_passport(value))
    return output_text



def process_csv(file_content, selected_types=None):
    """Process a CSV file content string. Returns processed rows and total PII count."""
    # Read the CSV content
    csv_file = io.StringIO(file_content)
    csv_reader = csv.DictReader(csv_file)
    fieldnames = csv_reader.fieldnames
    
    processed_rows = []
    total_pii_count = 0
    all_pii_found = []  # Track all PII found for the report

    # Process each row
    for row in csv_reader:
        processed_row = row.copy()
        row_pii_count = 0
        row_pii_found = []
        
        # Check each cell in the row for PII
        for key, value in row.items():
            if value:  # Only process non-empty cells
                pii_detected = detect_pii(value, selected_types)
                if pii_detected:
                    # Mask the PII in this cell
                    masked_value = deidentify_text(value, pii_detected)
                    processed_row[key] = masked_value
                    row_pii_count += len(pii_detected)
                    # Add to tracking
                    for pii_item in pii_detected:
                        row_pii_found.append({
                            "field": key,
                            "type": pii_item[1],
                            "original_value": pii_item[0],
                            "masked_value": "See processed data"
                        })
        
        processed_rows.append(processed_row)
        total_pii_count += row_pii_count
        all_pii_found.extend(row_pii_found)
    
    return processed_rows, fieldnames, total_pii_count, all_pii_found

def process_text(input_text, selected_types=None):
    """Process plain text (original function)."""
    pii_detected = detect_pii(input_text, selected_types)
    deidentified_text = deidentify_text(input_text, pii_detected)
    report = generate_report(input_text, deidentified_text, pii_detected)
    return deidentified_text, report

def generate_report(original_text, deidentified_text, pii_list):
    pii_counts = Counter(pii_type for _, pii_type in pii_list)
    report = {
        "original_text": original_text,
        "deidentified_text": deidentified_text,
        "pii_found": [
            {"type": pii_type, "value": value, "masked_value": "See deidentified text"}
            for (value, pii_type) in pii_list
        ],
        "metrics": {
            "total_pii_found": len(pii_list),
            "pii_counts": dict(pii_counts)
        }
    }
    return report


def process_file(file_content, filename, selected_types=None):
    """Main function that decides whether to process as text or CSV."""
    if filename.endswith('.csv'):
        # Process as CSV
        processed_rows, fieldnames, total_pii, pii_found = process_csv(file_content, selected_types)
        
        # Convert processed rows back to CSV string
        output_csv = io.StringIO()
        csv_writer = csv.DictWriter(output_csv, fieldnames=fieldnames)
        csv_writer.writeheader()
        csv_writer.writerows(processed_rows)
        processed_content = output_csv.getvalue()
        
        pii_counts = Counter(item['type'] for item in pii_found)
        
        report = {
            "file_type": "CSV",
            "metrics": {
                "total_pii_found": total_pii,
                "pii_counts": dict(pii_counts)
            },
            "pii_found": pii_found,
            "processed_rows": processed_rows[:5]  # Preview first 5 rows for frontend
        }
        
        return processed_content, report
    else:
        # Process as plain text
        processed_content, report = process_text(file_content, selected_types)
        report["file_type"] = "Text"
        return processed_content, report


if __name__ == "__main__":
    # Test with text
    sample_text = "My phone is 9876543210 and email is test@example.com. My name is John Doe. My Passport is A1234567."
    result, report = process_text(sample_text)
    print("Text Test:")
    print("Original:", sample_text)
    print("Processed:", result)
    print("---")
    
    # Test with specific PII types
    result, report = process_text(sample_text, ['PHONE_NUMBER', 'EMAIL', 'PASSPORT'])
    print("Filtered Test (Phone, Email, and Passport only):")
    print("Processed:", result)