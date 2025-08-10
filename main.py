import requests
import pprint
import json
import base64
def create_json(dictionary, name):
    with open(f'{name}.json', 'w', encoding='utf-8') as f:
        json.dump(dictionary, f, ensure_ascii=False, indent=4)
my_token = 'Token'
session = requests.Session()
session.auth = ('KocherginIvan', my_token)
page_start = 1
per_page = 10
language = 'python'
q_dig = f'settings.py+in:resp+language:python'
unsafe_patterns = [
            'eval(',  # Использование eval()
            'pickle.load',  # Небезопасная десериализация
            'SQL injection',  # Возможные SQL инъекции
        ]
headers = {
    'Accept': 'application/vnd.github.v3+json',
    'User-Agent': 'Python-GitHub-Search'
}
data_out = {
    'eval(': [],
    'pickle.load': [],
    'SQL injection': []
}
for search in unsafe_patterns:
    print('*' * 10, search, '*' * 10)
    q = f'{search}+in:file+language:python'
    num = 1
    for page in range(page_start, 2):
        url_api = f'https://api.github.com/search/code?q={q}&per_page={per_page}&page={page}'
        result = session.get(url=url_api,  headers= headers).json()
        for item in result['items']:
            r = session.get(url=item['git_url']).json()
            encoded_string = r['content']
            decoded_bytes = base64.b64decode(encoded_string)
            decoded_string = decoded_bytes.decode("utf-8")
            string = decoded_string.split('\n')
            for i in string:
                # print(i)
                if search in i:
                    out = {item['html_url']:{
                                            'words': language,
                                            'unsafe_modules': [{'name':item['name'],
                                                                 'unsafe code type': f'Вкоде используется {search}',
                                                                 'status': 'Потенциально опасен'
                                                              }]
                                            }
                           }
                    data_out[search].append(out)
                    print(num)
                    num += 1

create_json(data_out, 'unsafe_code')