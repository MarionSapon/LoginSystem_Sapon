from vercel_auth import Handler, post, signup

class handler(Handler):
    def do_POST(self):
        post(self, signup)
    def do_GET(self):
        self.method_not_allowed()
