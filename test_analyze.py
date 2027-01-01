"""Unit tests. Run them with: python -m unittest"""

import unittest
from email import policy
from email.parser import Parser

from analyze import check_display_name, check_reply_to, check_wording


def email(body="Hello", **headers):
    """Build an email from a body and headers, such as From or Reply_To."""
    lines = [f"{name.replace('_', '-')}: {value}" for name, value in headers.items()]
    return Parser(policy=policy.default).parsestr("\n".join(lines) + f"\n\n{body}\n")


class ReplyToTests(unittest.TestCase):
    def test_flags_a_different_domain(self):
        msg = email(From="a@bank.example", Reply_To="b@other.example")
        self.assertIsNotNone(check_reply_to(msg))

    def test_allows_the_same_domain(self):
        msg = email(From="a@bank.example", Reply_To="b@bank.example")
        self.assertIsNone(check_reply_to(msg))

    def test_skips_mailing_lists(self):
        msg = email(From="a@bank.example", Reply_To="b@other.example",
                    List_Id="<members.other.example>")
        self.assertIsNone(check_reply_to(msg))

    def test_ignores_a_name_without_an_address(self):
        # Genuine PayPal receipts do this
        msg = email(From="service@paypal.com", Reply_To='"Sam Lee"')
        self.assertIsNone(check_reply_to(msg))


class DisplayNameTests(unittest.TestCase):
    def test_flags_a_brand_on_another_domain(self):
        msg = email(From='"PayPal Security" <help@random-shop.example>')
        self.assertIsNotNone(check_display_name(msg))

    def test_flags_a_lookalike_domain(self):
        msg = email(From='"PayPal" <service@paypa1.com>')
        self.assertIsNotNone(check_display_name(msg))

    def test_flags_a_brand_domain_used_as_a_subdomain(self):
        msg = email(From='"PayPal" <service@paypal.com.evil.example>')
        self.assertIsNotNone(check_display_name(msg))

    def test_allows_the_real_brand(self):
        for address in ("service@paypal.com", "service@mail.paypal.com"):
            with self.subTest(address):
                msg = email(From=f'"PayPal" <{address}>')
                self.assertIsNone(check_display_name(msg))

    def test_only_matches_whole_words(self):
        # "ups" is in "groups", but it is not the delivery company
        msg = email(From='"Study groups" <hello@university.example>')
        self.assertIsNone(check_display_name(msg))

    def test_flags_the_recipients_own_domain(self):
        msg = email(From='"university.example Admin" <x@evil.example>',
                    To="student@university.example")
        self.assertIsNotNone(check_display_name(msg))

    def test_allows_a_real_colleague(self):
        msg = email(From='"university.example Admin" <it@university.example>',
                    To="student@university.example")
        self.assertIsNone(check_display_name(msg))


class WordingTests(unittest.TestCase):
    def test_flags_account_demands(self):
        for body in ("Please verify your account to continue.",
                     "Your mailbox will be deactivated.",
                     "You have 5 pending messages.",
                     "Click below to keep your current password."):
            with self.subTest(body):
                points, _ = check_wording(email(body))
                self.assertEqual(points, 20)

    def test_gives_urgent_wording_fewer_points(self):
        points, _ = check_wording(email("This is urgent."))
        self.assertEqual(points, 15)

    def test_counts_both_kinds_only_once(self):
        points, _ = check_wording(email("Urgent: verify your account."))
        self.assertEqual(points, 20)

    def test_allows_ordinary_wording(self):
        for body in ("Thanks for your payment. Your receipt is attached.",
                     "Update your profile to get a birthday voucher.",
                     "Your order has been sent."):
            with self.subTest(body):
                self.assertIsNone(check_wording(email(body)))


if __name__ == "__main__":
    unittest.main()
