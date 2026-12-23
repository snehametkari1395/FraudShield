"""Everyday scams that contain no link, no urgent wording and no famous brand, plus safe messages that resemble them.

Written before the rules in sender_signals.everyday_scam_signals and kept aside while those were written.
(channel, subject, sender, body)
"""

SCAMS = [
    ("Email", "Change of bank for my wages", "Lena Hoffmann <lena.hoffmann77@gmail.com>",
     "Good morning, I have opened an account with another bank. Please pay my wages there starting this month. I'll send you the IBAN once you reply."),
    ("Email", "Gehaltskonto", "Markus Weber <m.weber@web.de>",
     "Hallo, ich habe die Bank gewechselt. Bitte überweist mein Gehalt ab sofort auf das neue Konto: DE02120300000000202051. Danke, Markus"),
    ("Email", "Direct deposit", "Sofia Rossi <sofia.rossi@mail-box.example>",
     "Hi, can you update my direct deposit information before the next payroll run? What do you need from me?"),
    ("SMS", "", "+4915209876543", "Hi Mum, I dropped my phone in the sink. This is my new number, can you text me on WhatsApp?"),
    ("SMS", "", "+4917612312312", "Hallo Papa, ich habe eine neue Nummer. Die alte kannst du löschen. Melde dich mal bei mir."),
    ("SMS", "", "+447700900123", "Dad it's me, my phone broke so I'm using a friend's. Can you help me pay a bill today?"),
    ("Email", "Order confirmation 88213", "service@mc-protect.example",
     "Thank you for your purchase. $389.00 will be charged to your account today. If you did not place this order, call our team on +1 (888) 555-0147."),
    ("Email", "Ihr Abo wurde verlängert", "kundenservice@pc-schutz.example",
     "Ihr Abonnement wurde für 299,99 EUR verlängert. Falls Sie dies nicht autorisiert haben, rufen Sie uns an: +49 30 55501234."),
    ("SMS", "", "+4915511122233", "Hi, we're hiring! Earn 200-400 EUR per day from your phone, no experience needed. Text Lisa on WhatsApp."),
    ("Email", "Flexible side income", "team@click-tasks.example",
     "Like videos and get paid up to $250 daily. Zero skills needed. Contact our coordinator on Telegram to start."),
    ("Email", "New payment instructions", "ar@lab-equipment-group.example",
     "Hello, please note that we have changed banks. Use the new account for all outstanding invoices from now on. The previous account is no longer active."),
    ("Email", "Neue Kontoverbindung", "buchhaltung@medizin-bedarf.example",
     "Sehr geehrte Damen und Herren, unsere Kontoverbindung hat sich geändert. Bitte begleichen Sie offene Rechnungen nur noch auf das neue Konto."),
]

SAFE = [
    ("Email", "Payslips for December", "hr@payroll-office.example", "Your December payslip is now available in the staff portal. Salaries are paid on the 28th."),
    ("Email", "Gehaltsabrechnung", "personal@klinik-verwaltung.example", "Die Gehaltsabrechnung für Dezember liegt im Mitarbeiterportal bereit."),
    ("SMS", "", "+4915201111111", "Hi Mum, train is late, I'll be home at seven. Can you keep dinner warm?"),
    ("SMS", "", "+4915202222222", "Hallo Papa, kannst du mich um 18 Uhr vom Bahnhof abholen?"),
    ("Email", "New phone extension", "Karin Schulz <karin.schulz@partner-lab.example>", "Hello all, our lab has a new phone number from Monday: extension 4410. The old one forwards until March."),
    ("Email", "Your subscription renews in January", "billing@journal-club.example", "Your journal subscription renews on 15 January for 89 EUR. You can cancel any time in your account settings."),
    ("Email", "Order confirmation 5521", "orders@scrubs-shop.example", "Thank you for your order. 64.90 EUR was charged to your card. Questions? Call us on +49 30 5550199, Monday to Friday."),
    ("Email", "Open position: ward nurse", "careers@city-hospital.example", "We are hiring a ward nurse, full time, 3,900 EUR per month. Two years of experience required. Apply through our careers page."),
    ("Email", "Invoice 7781", "billing@cleaning-service.example", "Please find our invoice for December attached. Our bank details have not changed."),
    ("Email", "Accounts for new starters", "it-office@partner-clinic.example", "The new account for Dr. Yilmaz is ready. She can collect her badge on Monday."),
    ("Email", "Bank holiday opening hours", "info@pharmacy-east.example", "We are closed on the bank holiday. Orders placed before noon on Friday will arrive on Saturday."),
    ("Email", "Overdue invoice reminder", "accounts@linen-hire.example", "Our records show invoice 4410 is still open. Could you let us know when payment is planned? Thank you."),
]
