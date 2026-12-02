import pickle
import subprocess

import yaml
from flask import Flask, render_template, render_template_string, request

app = Flask(__name__)


@app.route('/search')
def search():
    name = request.args.get('name')
    cur.execute(f"SELECT * FROM items WHERE name = '{name}'")


@app.route('/search-safe')
def search_safe():
    cur.execute('SELECT * FROM items WHERE name = %s', (request.args.get('name'),))


@app.route('/greet')
def greet():
    return render_template_string('<p>Hello ' + request.args.get('name') + '</p>')


@app.route('/greet-safe')
def greet_safe():
    return render_template('greet.html', name=request.args.get('name'))


@app.route('/import', methods=['POST'])
def import_data():
    return str(pickle.loads(request.data))


@app.route('/config', methods=['POST'])
def config():
    return str(yaml.load(request.data))


@app.route('/config-safe', methods=['POST'])
def config_safe():
    return str(yaml.safe_load(request.data))


@app.route('/convert')
def convert():
    subprocess.run('convert ' + request.args.get('file') + ' out.png', shell=True)
