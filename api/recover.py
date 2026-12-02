from vercel_auth import Handler, post, recover

class handler(Handler):
    def do_POST(self):
        post(self, recover)
    def do_GET(self):
        self.method_not_allowed()
