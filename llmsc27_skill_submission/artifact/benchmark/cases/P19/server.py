from settings import API_KEY, ENDPOINT
import requests

def call(q):
    return requests.post(ENDPOINT, json={'q': q, 'k': API_KEY})
