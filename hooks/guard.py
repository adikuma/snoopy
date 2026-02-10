import sys
import json

def main():
    data = json.loads(sys.stdin.read())
    sys.exit(0)

if __name__ == "__main__":
    main()
