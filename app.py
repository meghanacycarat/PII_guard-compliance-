# app.py
from flask import Flask, render_template, request, jsonify
from piiproj import process_file  # Import the updated function!
import os
import json

app = Flask(__name__)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/process', methods=['POST'])
def process():
    try:
        uploaded_file = request.files['file']
        pii_types = json.loads(request.form.get('piiTypes', '[]'))
        
        if uploaded_file.filename != '':
            # Read the file content
            file_content = uploaded_file.read().decode('utf-8')
            filename = uploaded_file.filename
            
            # Process the file based on its type with selected PII types
            processed_content, report = process_file(file_content, filename, pii_types)
            
            # Prepare the response
            response = {
                "success": True,
                "processed_content": processed_content,
                "report": report,
                "file_type": report.get("file_type", "Unknown")
            }
            return jsonify(response)
        else:
            return jsonify({"error": "Please upload a file."}), 400

    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == '__main__':
    app.run(debug=True)