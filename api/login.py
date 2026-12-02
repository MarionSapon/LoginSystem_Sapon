from vercel_auth import Handler, post, login

class handler(Handler):
    def do_POST(self):
        post(self, login)
    def do_GET(self):
        self.method_not_allowed()
