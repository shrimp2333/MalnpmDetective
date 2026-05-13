import os
import json


def configure():
    """
    Configure the settings of the npm package feature extractor.
    """
    print('Configuring the settings...')
    current_path = os.path.dirname(os.path.abspath(__file__))
    settings_file_path = os.path.join(current_path, 'conf/settings.json')

    try:
        with open(settings_file_path, 'r') as f:
            current_settings = json.load(f)
    except FileNotFoundError:
        print(f'Error: {settings_file_path} not found!')
        exit(1)
    except json.decoder.JSONDecodeError:
        print(f'Error: {settings_file_path} is not a valid json file!')
        exit(1)
    
    print('Please configure the settings (Press Enter key to use current settings):')
    print('1. Configure the path of the datasets:')
    print(f'    Current path of the datasets: {current_settings["path"]["datasets"]}')
    print('    Enter the new path of the datasets:')
    datasets_path = input().strip()
    print('2. Configure the path of the features:')
    print(f'    Current path of the features: {current_settings["path"]["features"]}')
    print('    Enter the new path of the features:')
    features_path = input().strip()
    print('3. Configure the path of the feature positions:')
    print(f'    Current path of the feature positions: {current_settings["path"]["feature-positions"]}')
    print('    Enter the new path of the feature positions:')
    feature_positions_path = input().strip()

    print('Saving the new settings...')
    # 更新配置（如果用户输入了新值则使用新值，否则保持原值）
    if datasets_path:
        current_settings['path']['datasets'] = datasets_path
    if features_path:
        current_settings['path']['features'] = features_path
    if feature_positions_path:
        current_settings['path']['feature-positions'] = feature_positions_path
    
    print('Creating the new directories...')
    # 只创建必要的目录
    os.makedirs(current_settings['path']['datasets'], exist_ok=True)
    os.makedirs(current_settings['path']['features'], exist_ok=True)
    os.makedirs(current_settings['path']['feature-positions'], exist_ok=True)
    print('Creating the new directories successfully!')
    
    try:
        with open(settings_file_path, 'w') as f:
            json.dump(current_settings, f, indent=4)
    except FileNotFoundError:
        print(f'Error: {settings_file_path} not found!')
        exit(1)
    except json.decoder.JSONDecodeError:
        print(f'Error: {settings_file_path} is not a valid json file!')
        exit(1)
    print('Saving the new settings successfully!')
    print('Configure successfully!')

if __name__ == '__main__':
    print("""
 npm Package Feature Extractor - Configuration Tool
""")
    configure()
