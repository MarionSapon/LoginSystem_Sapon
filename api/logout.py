from vercel_auth import Handler, post, logout

class handler(Handler):
    def do_POST(self):
        post(self, logout)
    def do_GET(self):
        self.method_not_allowed()
