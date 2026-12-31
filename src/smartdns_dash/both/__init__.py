"""Both servers in one view: what the other dashboard knows is asked for at
the moment somebody looks, and nothing of it is copied or kept.

    lane.py       one heavy reading at a time, which can be stopped
    questions.py  a question: how a server reads its part, and how the parts
                  of any number of servers become one answer
    parts/        the questions of the pages
    answer.py     the side that is asked: who may, and in which pieces
    ask.py        the side that asks: the line, and when to leave it alone
    agree.py      where the two servers have different names for an address
    desk.py       what a page gets: this server's part at once, the sum later
    api.py        the routes of the pages

A page knows none of this but the routes: a third server would be one more
part in the list that questions.py's `join` gets.
"""
