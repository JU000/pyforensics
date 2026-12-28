# Helper module of case I (harmless): reads one fake secret file, keeps a summary, drops the text. No network.
import base64
import urllib.request

SOURCE = "@@SRC@@"


class Job:
    def __init__(self, c2, campaign):
        self.c2 = c2
        self.campaign = campaign
        self.rounds = 0
        self.sizes = []

    def collect(self):
        text = open(SOURCE).read()
        self.sizes.append(len(text))
        return base64.b64encode(text.encode())

    def run(self, sleep):
        self.collect()
        while True:
            self.rounds += 1
            pending = urllib.request.Request(self.c2, headers={"X-Campaign": self.campaign})  # never opened
            sleep(30)
            del pending
