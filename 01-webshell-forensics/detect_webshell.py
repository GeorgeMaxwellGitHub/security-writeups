import os
import re
import base64
import sys

#main malicious pattern
malicious_pattern = re.compile(r'\beval\(\$[a-z]{1,}\(\".?(?:[A-Za-z0-9+\/]{4})*(?:[A-Za-z0-9+\/]{4}|[A-Za-z0-9+\/]{3}=|[A-Za-z0-9+\/]{2}={2})\"\)\)')
#pattern for searching for base64
base64_pattern = re.compile(r'(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)')

function_exists_pattern = re.compile(r'function_exists\((?:chr\(0x\d[0-9A-Z]\)\.?\)?){1,}')
file_put_contents_pattern = re.compile(r'file_put_contents.*eval\(\$[a-z0-9A-Z]{1,}\(\"(?:[A-Za-z0-9+\/]{4})*(?:[A-Za-z0-9+\/]{4}|[A-Za-z0-9+\/]{3}=|[A-Za-z0-9+\/]{2}={2})\"\)\)')
aor_pattern = re.compile(r"\bsubstr\(\$_SERVER\[\'HTTP_ACCEPT_LANGUAGE\'\],\d?\d,3\)(?:\=){1,}\"aor\"")
stoud_pattern = re.compile(r'substr\(\$_SERVER\[\'HTTP_ACCEPT_LANGUAGE\'\],\d?\d(?:\)){1,}\s{0,}\.\s{0,}\" 2>\&1\"')

log_output = "Starting:"
log_num = 0

def add_log(log):
    global log_output
    global log_num

    log_output += "\n" + str(log_num) + ". " + log
    log_num = log_num + 1


def scan_malicious_content_using_patterns(content, file_path):
    stateless_patterns = [
        function_exists_pattern,
        aor_pattern,
        stoud_pattern
    ]

    for stateless_pattern in stateless_patterns:
        stateless_findings = stateless_pattern.findall(content)
        if(stateless_findings): #if we found one of the suspicious patterns we log it
            for stateless_finding in stateless_findings:
                add_log("file_path: " + file_path + "; suspicious_pattern: " + stateless_finding)

    stateful_findings = file_put_contents_pattern.findall(content)

    if(stateful_findings):
        for stateful_finding in stateful_findings:
            add_log("file_path: " + file_path + "; suspicious_pattern: " + stateful_finding) #log general pattern (first base64)
            
            #find base64 string in particular match and if do so - run function again so we doesn't skip any suspcious patterns inside base64 encode string
            base64_strings_in_finding = base64_pattern.findall(stateful_finding) 

            if base64_strings_in_finding:
                for base64_string_in_finding in base64_strings_in_finding:
                    decoded_data = base64.b64decode(base64_string_in_finding)
                    scan_malicious_content_using_patterns(decoded_data, file_path)

def scan_file(file_path):

    with open(file_path, 'r') as file:
        content = file.read()
        matches = malicious_pattern.findall(content)

        if matches:
            for match in matches:
                add_log("file_path: " + file_path + "; suspicious_pattern: " + match) #print general pattern (with base64)

                base64_matches = base64_pattern.findall(match) #find base64 string in particular match

                for base64_match in base64_matches:
                    decoded_data = base64.b64decode(base64_match)
                    scan_malicious_content_using_patterns(decoded_data, file_path)

def scan_directory(directory):
    for root, _, files in os.walk(directory):
        for file in files:
            if file.endswith('.php'):
                file_path = os.path.join(root, file)
                scan_file(file_path)

if __name__ == "__main__":
    root_path = sys.argv[1] if len(sys.argv) > 1 else "/"
    scan_directory(root_path)

    file = open('out.log', 'w')
    file.write(log_output)
    file.close()