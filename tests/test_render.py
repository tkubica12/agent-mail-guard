import unittest
from email.message import EmailMessage

from guard.gmail import _message
from guard.imap import _parse
from guard.model import Message
from guard.service import Guard, Policy
from guard.text import html_text
from tests.test_policy import Fake, PAN


FIDELITY = [
    ("paragraphs", "<p>Hello Alex,</p><p>The blue book is ready for collection on 3 May.</p>",
     ("Alex", "blue book", "3 May")),
    ("contacts", '<div>Alex Example<br><a href="mailto:desk@example.org">desk@example.org</a><br>'
     'Example Street 7, 100 00<br>+420 000 111 222</div>',
     ("Alex Example", "desk@example.org", "Example Street 7, 100 00", "+420 000 111 222")),
    ("list", "<p>Potřebujeme:</p><ol><li>12 sešitů</li><li>3 tužky</li><li>2 obálky</li></ol>",
     ("12 sešitů", "3 tužky", "2 obálky")),
    ("data", "<table><caption>Invoice 203145</caption><tr><th>Item</th><th>Total</th></tr>"
     "<tr><td>Paper</td><td>240 Kč</td></tr><tr><td>Ink</td><td>160 Kč</td></tr></table>",
     ("Invoice 203145", "Paper", "240 Kč", "Ink", "160 Kč")),
    ("layout", '<table role="presentation"><tr><td><img src="https://example.org/pixel"></td>'
     '<td><b>Shipment</b> AB123460</td></tr><tr><td>Arrival</td><td>12:45</td></tr></table>',
     ("Shipment", "AB123460", "Arrival", "12:45")),
    ("hidden", '<div hidden>Preview text for the inbox only. This line is not part of the receipt.</div>'
     '<p>Objednávka 203109</p><p>Částka: 815 Kč</p>', ("203109", "815 Kč")),
]


class Render(unittest.TestCase):
    def test_fidelity(self):
        for name, html, values in FIDELITY:
            with self.subTest(name=name):
                msg = _message(dict(Id="f", Body=html))
                body = Guard(Fake(msg)).read("f")["body"]
                for value in values:
                    self.assertIn(value, body)

    def test_structured_text_no_active_elements(self):
        html = """
        <style>.teaser { display: none !important; }</style>
        <p>Contact <a href="https://example.org/a?tracker=private">reader@example.org</a></p>
        <p class="teaser">private</p><div hidden>private</div><span aria-hidden="true">private</span>
        <span style="font-size:0px">private</span><span style="opacity:0">private</span>
        <script>private</script><img src="https://example.org/t" alt="private"><svg>private</svg>
        <form><button>private</button></form><iframe>private</iframe>
        <ul><li>First</li><li>Second</li></ul>
        <table><tr><th>Item</th><th>Cost</th></tr><tr><td>Book</td><td>24 Kč</td></tr></table>
        <table role="presentation"><tr><td>Hello</td><td>there</td></tr></table>
        <p>![photo](https://example.org/a) &lt;script&gt; [link](target)</p>
        """
        text, signals = html_text(html)
        self.assertIn("Contact reader@example.org", text)
        self.assertIn("- First\n- Second", text)
        self.assertIn("| Item | Cost |\n|---|---|\n| Book | 24 Kč |", text)
        self.assertIn("Hello there", text)
        self.assertIn("private", str(signals))
        for part in ("private", "<", "![photo]", "[link]", "https://", "| Hello |"):
            self.assertNotIn(part, text)

    def test_rendered_split_number_and_mask_before_preview(self):
        msg = _message(dict(Id="a", Body=f"<p>{PAN[:6]}<b>{PAN[6:]}</b></p><p>Call +420 000 123 456</p>"))
        guard = Guard(Fake(msg))
        self.assertNotIn(PAN, str(guard.search()))
        self.assertEqual(guard.read("a")["body"], "[redacted]\n\nCall +420 000 123 456")

    def test_plain_mime_has_no_active_image_or_hidden_link(self):
        msg = Message("a", text="Desk <reader@example.org>\n![pixel](https://example.org/t)\n"
                                '<img src="https://example.org/tracker">\n[News](https://example.org/hidden)')
        text = Guard(Fake(msg)).read("a")["body"]
        self.assertIn("Desk <reader@example.org>", text)
        self.assertIn("News", text)
        self.assertNotIn("<img", text)
        self.assertNotIn("/tracker", text)
        self.assertNotIn("![", text)
        self.assertNotIn("/hidden", text)

    def test_policy_before_thread_cleanup(self):
        policy = Policy(strip_signature=True, strip_quotes=True)
        for html in ["<p>News</p><blockquote>Account recovery</blockquote>",
                     '<p>News</p><span hidden>Verify your account</span>',
                     '<p>News</p><div class="gmail_signature">Password reset</div>']:
            msg = _message(dict(Id="a", Body=html))
            self.assertTrue(Guard(Fake(msg), policy).read("a")["security_withheld"])
        for msg in [_message(dict(Id="a", Body="<p>News</p><blockquote>Old</blockquote><div class='gmail_signature'>Footer</div>")),
                    Message("a", text="News\n> Old\n-- \nFooter")]:
            self.assertIn("Old", Guard(Fake(msg)).read("a")["body"])
            self.assertEqual(Guard(Fake(msg), policy).read("a")["body"], "News")

    def test_mime_alternatives_and_encoded_headers(self):
        for plain in ["See HTML", "Contact reader@example.org", "Password reset"]:
            message = EmailMessage()
            message["Subject"] = "Zpráva o nákupu"
            message.set_content(plain)
            message.add_alternative("<ol><li>Book 123</li><li>Chair</li></ol>", subtype="html")
            msg = _parse(Message("a"), message.as_bytes(), False)
            result = Guard(Fake(msg)).read("a")
            if plain == "Password reset":
                self.assertIsNone(result["body"])
            else:
                self.assertEqual(result["subject"], "Zpráva o nákupu")
                self.assertEqual(result["body"], "1. Book 123\n2. Chair" if plain == "See HTML" else plain)
