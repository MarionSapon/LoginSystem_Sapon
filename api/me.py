from vercel_auth import Handler, current_user

class handler(Handler):
    def do_GET(self):
        current_user(self)
    def do_POST(self):
        self.method_not_allowed()
